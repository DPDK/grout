// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2024 Robin Jarry
// Copyright (c) 2026 SmartShare Systems

// This file must be included in *one* of your client application files.

#pragma once

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/queue.h>

#ifdef GR_REQ
#error "gr_api_client_impl.h must be included *first*, before any other gr_*.h headers"
#endif

struct api_message {
	uint32_t type;
	const char *name;
	size_t payload_min_size;
	bool stream;
};

struct api_module {
	const struct api_message *messages[1 << 16];
};

static struct api_module *modules[1 << 16];

static const struct api_message *get_message(uint32_t type) {
	uint16_t mod = (type >> 16) & 0xffff;
	uint16_t msg = type & 0xffff;

	if (modules[mod] != NULL && modules[mod]->messages[msg] != NULL)
		return modules[mod]->messages[msg];

	errno = EIDRM;
	return NULL;
}

static void register_message(const struct api_message *m) {
	const struct api_message *existing = get_message(m->type);
	uint16_t mod = (m->type >> 16) & 0xffff;
	uint16_t msg = m->type & 0xffff;

	if (existing != NULL) {
		fprintf(stderr,
			"fatal: message %s has duplicate type id %#08x with message %s\n",
			m->name,
			m->type,
			existing->name);
		abort();
	}
	if (modules[mod] == NULL) {
		modules[mod] = calloc(1, sizeof(*modules[mod]));
		if (modules[mod] == NULL) {
			fprintf(stderr, "fatal: cannot allocate memory\n");
			abort();
		}
	}
	modules[mod]->messages[msg] = m;
}

#define GR_REQ(r, req, resp)                                                                       \
	static const struct api_message r##_msg = {                                                \
		.type = r,                                                                         \
		.name = #r,                                                                        \
		.payload_min_size = sizeof(resp),                                                  \
	};                                                                                         \
	static void __attribute__((constructor, used)) r##_init(void) {                            \
		register_message(&r##_msg);                                                        \
	}

#define GR_REQ_STREAM(r, req, resp)                                                                \
	static const struct api_message r##_msg = {                                                \
		.type = r,                                                                         \
		.name = #r,                                                                        \
		.payload_min_size = sizeof(resp),                                                  \
		.stream = true,                                                                    \
	};                                                                                         \
	static void __attribute__((constructor, used)) r##_init(void) {                            \
		register_message(&r##_msg);                                                        \
	}

#define GR_EVENT(e, obj) GR_REQ(e, , obj)

#include <grout.h>

#include <getopt.h>
#include <poll.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

const char *gr_api_message_name(uint32_t type) {
	const struct api_message *m = get_message(type);
	static __thread char buf[64];
	if (m == NULL) {
		snprintf(buf, sizeof(buf), "0x%08x?", type);
		return buf;
	}
	return m->name;
}

struct response {
	struct gr_api_response header;
	void *payload;
	int fd; // received via SCM_RIGHTS, -1 if none
	STAILQ_ENTRY(response) next;
};

struct gr_api_client {
	int sock_fd;
	struct gr_hello_resp info;
	STAILQ_HEAD(, response) responses;
	size_t recv_buf_off;
	size_t recv_buf_len;
	char recv_buf[sizeof(struct gr_api_response) + GR_API_MAX_MSG_LEN];
};

const struct gr_hello_resp *gr_api_client_info(const struct gr_api_client *client) {
	return &client->info;
}

struct gr_api_client *gr_api_client_connect(const char *sock_path) {
	union {
		struct sockaddr_un un;
		struct sockaddr a;
	} addr;

	struct gr_api_client *client = calloc(1, sizeof(*client));
	if (client == NULL)
		goto err;

	STAILQ_INIT(&client->responses);
	client->sock_fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (client->sock_fd == -1)
		goto err;

	sock_path = gr_api_sock_path(sock_path);

	addr.un.sun_family = AF_UNIX;
	if (memccpy(addr.un.sun_path, sock_path, 0, sizeof(addr.un.sun_path)) == NULL) {
		errno = ENAMETOOLONG;
		goto err;
	}

	if (connect(client->sock_fd, &addr.a, sizeof(addr.un)) < 0)
		goto err;

	struct gr_hello_req hello = {.api_version = GR_API_VERSION, .version = GROUT_VERSION};
	void *resp = NULL;
	if (gr_api_client_send_recv(client, GR_HELLO, sizeof(hello), &hello, &resp) < 0)
		goto err;
	if (resp != NULL) {
		client->info = *(const struct gr_hello_resp *)resp;
		free(resp);
	}

	return client;

err:
	int errsave = errno;
	gr_api_client_disconnect(client);
	errno = errsave;
	return NULL;
}

int gr_api_client_disconnect(struct gr_api_client *client) {
	if (client == NULL)
		return 0;
	int ret = close(client->sock_fd);
	while (!STAILQ_EMPTY(&client->responses)) {
		struct response *resp = STAILQ_FIRST(&client->responses);
		STAILQ_REMOVE_HEAD(&client->responses, next);
		if (resp->fd >= 0)
			close(resp->fd);
		free(resp->payload);
		free(resp);
	}
	free(client);
	return ret;
}

static ssize_t recv_all(struct gr_api_client *c, void *buf, size_t len) {
	size_t remaining = len;
	char *ptr = buf;
	ssize_t n;

	while (remaining > 0) {
		if (c->recv_buf_len > 0) {
			// First, consume any data present in the buffer.
			n = remaining < c->recv_buf_len ? remaining : c->recv_buf_len;
			memcpy(ptr, c->recv_buf + c->recv_buf_off, n);
			c->recv_buf_off += n;
			c->recv_buf_len -= n;
			ptr += n;
			remaining -= n;
			continue;
		}

		// Then, receive as much data as possible in the buffer.
		c->recv_buf_off = 0;
		n = recv(c->sock_fd, c->recv_buf, sizeof(c->recv_buf), 0);
		if (n > 0) {
			c->recv_buf_len = n;
			continue;
		}

		if (n == 0) {
			errno = ECONNRESET;
			return len - remaining;
		} else if (n < 0) {
			if (remaining < len && (errno == EAGAIN || errno == EWOULDBLOCK)) {
				// Blocking mid-transmission, wait for socket to be readable again.
				struct pollfd pfd = {.fd = c->sock_fd, .events = POLLIN};
				poll(&pfd, 1, -1);
				continue;
			}
		}
		return n;
	}

	return len;
}

long int gr_api_client_send(
	struct gr_api_client *client,
	uint32_t req_type,
	size_t tx_len,
	const void *tx_data
) {
	static uint32_t message_id;

	if (client == NULL || (tx_len == 0 && tx_data != NULL) || (tx_len > 0 && tx_data == NULL))
		return errno_set(EINVAL);

	struct gr_api_request req = {
		.id = ++message_id,
		.payload_len = tx_len,
		.type = req_type,
	};
	struct iovec vec[2] = {{&req, sizeof(req)}, {(void *)tx_data, tx_len}};
	struct msghdr msg = {.msg_iov = vec, .msg_iovlen = tx_len > 0 ? 2 : 1};
	size_t total_len = vec[0].iov_len + vec[1].iov_len;
	size_t remaining = total_len;

	while (msg.msg_iovlen > 0) {
		int n = sendmsg(client->sock_fd, &msg, MSG_NOSIGNAL);
		if (n < 0) {
			if (remaining < total_len && (errno == EAGAIN || errno == EWOULDBLOCK)) {
				// Blocking mid-transmission, wait for socket to be writable again.
				struct pollfd pfd = {.fd = client->sock_fd, .events = POLLOUT};
				poll(&pfd, 1, -1);
				continue;
			}
			// A negative errno value, as documented, e.g. -EPIPE when the
			// server went away: not -1, which callers would read as -EPERM.
			return -errno;
		}
		remaining -= n;
		while (n > 0) {
			if ((int)msg.msg_iov->iov_len <= n) {
				n -= msg.msg_iov->iov_len;
				msg.msg_iov++;
				msg.msg_iovlen--;
			} else {
				msg.msg_iov->iov_len -= n;
				msg.msg_iov->iov_base = (char *)msg.msg_iov->iov_base + n;
				n = 0;
			}
		}
	}

	return req.id;
}

// Receive a response header, potentially with an SCM_RIGHTS fd.
// Uses recvmsg() so ancillary data is captured.
static int
recv_response_header(struct gr_api_client *c, struct gr_api_response *resp, int *recv_fd) {
	*recv_fd = -1;

	// If a previous read-ahead already buffered (part of) this header,
	// consume it from the buffer instead of reading the socket directly.
	// The kernel never coalesces an SCM_RIGHTS message with preceding data
	// on a stream socket, so buffered header bytes never carry an fd.
	if (c->recv_buf_len > 0)
		return recv_all(c, resp, sizeof(*resp)) == (ssize_t)sizeof(*resp) ? 0 : -1;

	union {
		char buf[CMSG_SPACE(sizeof(int))];
		struct cmsghdr align;
	} cmsg_buf;
	memset(&cmsg_buf, 0, sizeof(cmsg_buf));

	struct iovec iov = {.iov_base = resp, .iov_len = sizeof(*resp)};
	struct msghdr msg = {
		.msg_iov = &iov,
		.msg_iovlen = 1,
		.msg_control = cmsg_buf.buf,
		.msg_controllen = sizeof(cmsg_buf.buf),
	};

	ssize_t n = recvmsg(c->sock_fd, &msg, MSG_CMSG_CLOEXEC);

	if (n == 0) {
		errno = ECONNRESET;
		return -1;
	}
	if (n < 0)
		return -1;

	// Capture the fd right away: the kernel has already installed it in our
	// table, so it must be retrieved even if the header is split across reads,
	// otherwise it leaks.
	struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
	if (cmsg != NULL && cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS)
		memcpy(recv_fd, CMSG_DATA(cmsg), sizeof(int));

	// A stream socket may deliver fewer bytes than a full header. Read the
	// remainder rather than rejecting a valid response.
	if ((size_t)n < sizeof(*resp)) {
		size_t rest = sizeof(*resp) - n;
		if (recv_all(c, (char *)resp + n, rest) != (ssize_t)rest) {
			if (*recv_fd >= 0) {
				close(*recv_fd);
				*recv_fd = -1;
			}
			return -1;
		}
	}

	return 0;
}

int gr_api_client_recv_fd(
	struct gr_api_client *client,
	uint32_t req_type,
	uint32_t for_id,
	void **rx_data,
	int *fd
) {
	struct response *cached = NULL;
	const struct api_message *m;
	struct gr_api_response resp;
	void *payload = NULL;
	int recv_fd = -1;

	if (fd != NULL)
		*fd = -1;

	if (client == NULL)
		return errno_set(EINVAL);

	// Before receiving from the socket,
	// check if there are any cached messages with the requested ID.
	STAILQ_FOREACH (cached, &client->responses, next) {
		if (cached->header.for_id == for_id)
			break;
	}
	if (cached != NULL) {
		// Remove the cached message from the list and return it.
		STAILQ_REMOVE(&client->responses, cached, response, next);
		resp = cached->header;
		payload = cached->payload;
		recv_fd = cached->fd;
		free(cached);
		goto out;
	}
recv:
	// No matching cached message, try to receive one from the socket.
	if (recv_response_header(client, &resp, &recv_fd) < 0)
		goto err;

	if (resp.payload_len > GR_API_MAX_MSG_LEN) {
		errno = EMSGSIZE;
		goto err;
	}
	if (resp.payload_len > 0) {
		// receive payload *before* checking response status to drain socket buffer
		if ((payload = malloc(resp.payload_len)) == NULL)
			goto err;
		if (recv_all(client, payload, resp.payload_len) != resp.payload_len)
			goto err;
	}
	if (resp.for_id != for_id) {
		// Not the message ID we expected. Enqueue it to the cached messages.
		cached = malloc(sizeof(*cached));
		if (cached == NULL)
			goto err;
		cached->header = resp;
		cached->payload = payload;
		cached->fd = recv_fd;
		STAILQ_INSERT_TAIL(&client->responses, cached, next);
		payload = NULL;
		recv_fd = -1;
		// And try to receive the next message until we get the correct ID.
		goto recv;
	}
out:
	if (resp.status != 0) {
		errno = resp.status;
		goto err;
	}

	m = get_message(req_type);
	if (m == NULL) {
		goto err;
	}

	if (resp.payload_len < m->payload_min_size && (!m->stream || resp.payload_len != 0)) {
		errno = EMSGSIZE;
		goto err;
	}
	if (payload != NULL) {
		if (rx_data == NULL) {
			errno = EPROTO;
			goto err;
		}
		*rx_data = payload;
	}
	if (fd != NULL)
		*fd = recv_fd;
	else if (recv_fd >= 0)
		close(recv_fd);

	return resp.payload_len;
err:
	int errsave = errno;
	if (recv_fd >= 0)
		close(recv_fd);
	free(payload);
	errno = errsave;
	return -errno;
}

int gr_api_client_recv(
	struct gr_api_client *client,
	uint32_t req_type,
	uint32_t for_id,
	void **rx_data
) {
	return gr_api_client_recv_fd(client, req_type, for_id, rx_data, NULL);
}

int gr_api_client_event_recv(struct gr_api_client *c, struct gr_api_event **event) {
	const struct api_message *m;
	struct gr_api_event header;

	*event = NULL;
	if (recv_all(c, &header, sizeof(header)) != sizeof(header))
		goto err;

	if (header.payload_len > GR_API_MAX_MSG_LEN) {
		errno = EMSGSIZE;
		goto err;
	}
	m = get_message(header.ev_type);
	if (m == NULL) {
		goto err;
	}
	if (header.payload_len < m->payload_min_size) {
		errno = EMSGSIZE;
		goto err;
	}
	if ((*event = malloc(sizeof(header) + header.payload_len)) == NULL)
		goto err;
	**event = header;
	if (recv_all(c, PAYLOAD(*event), header.payload_len) != (int)header.payload_len)
		goto err;
	return sizeof(header) + header.payload_len;

err:
	free(*event);
	*event = NULL;
	return -errno;
}

// Drain remaining responses from a stream request until the terminator arrives.
int __gr_api_client_stream_drain(struct gr_api_client *c, uint32_t req_type, uint32_t for_id) {
	void *ptr;
	int ret;

	do {
		ptr = NULL;
		ret = gr_api_client_recv(c, req_type, for_id, &ptr);
		free(ptr);
	} while (ptr != NULL);

	return ret;
}
