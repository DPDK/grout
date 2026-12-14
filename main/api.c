// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2024 Robin Jarry

#include "api.h"
#include "config.h"
#include "event.h"
#include "log.h"
#include "module.h"
#include "sys_queue.h"
#include "unix.h"
#include "vec.h"

#include <gr_api.h>
#include <gr_assert.h>
#include <gr_macro.h>
#include <gr_version.h>

#include <event2/buffer.h>
#include <event2/bufferevent.h>
#include <event2/event.h>
#include <event2/listener.h>

#include <stdlib.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <unistd.h>

LOG_TYPE("api");

static pid_t socket_pid(int fd) {
	struct ucred cred;
	socklen_t len;

	len = sizeof(cred);
	if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) == -1)
		return errno_log(errno, "getsockopt(SO_PEERCRED)");

	return cred.pid;
}

struct subscription {
	bool suppress_self_events;
	struct bufferevent *bev;
	pid_t pid;
};

// List of subscribers to GR_EVENT_ALL
static vec struct subscription *all_events_subs;
// 2 dimensional array of subscribers to events.
//
// Example to get a list of sockets subscribed to ev_type = 0xacdc3003:
//
//                           GR_INFRA_MODULE
//                                  |
//                                  v
//           +-----------------------------------------------------+
//  mod_subs | 0 | 1 | 2 | ...  | 0xacdc |  ...  | 0xfffe | 0xffff |
//           +-----------------------------------------------------+
//             NULL    NULL         |              NULL     NULL
//                                  v
//                      struct module_subscribers
//                              sockets
//                             +--------+
//                             | 0x0000 |
//                             |--------|
//                             | ...... |
//                             |--------|
//  GR_EVENT_IFACE_ADD         | 0x1001 |
//                             |--------|
//  GR_EVENT_IFACE_DEL         | 0x1002 |
//                             |--------|
//                             | ...... |
//                             |--------|
//  GR_EVENT_NEXTHOP_UPDATE -> | 0x3003 | -> vec of evutil_socket_t
//                             |--------|
//                             | ...... |
//                             |--------|
//                             | 0xfffe |
//                             |--------|
//                             | 0xffff |
//                             +--------+
//
struct module_subscribers {
	vec struct subscription *ev_subs[UINT_NUM_VALUES(uint16_t)];
};
static struct module_subscribers *mod_subs[UINT_NUM_VALUES(uint16_t)];
static LIST_HEAD(, api_ctx) clients = LIST_HEAD_INITIALIZER(clients);
// PID of the current request while API handler is called.
static __thread pid_t cur_req_pid;
// Callbacks invoked when a client connection is torn down.
static vec api_disconnect_cb *disconnect_cbs;

void api_disconnect_register(api_disconnect_cb cb) {
	vec_add(disconnect_cbs, cb);
}

void api_send_notifications(uint32_t ev_type, const void *obj) {
	struct subscription *ev_subs = NULL;
	struct module_subscribers *subs;
	struct subscription *s;
	struct gr_api_event e;
	void *data = NULL;
	uint16_t mod, ev;
	int len;

	mod = (ev_type >> 16) & 0xffff;
	ev = ev_type & 0xffff;
	subs = mod_subs[mod];
	if (subs != NULL)
		ev_subs = subs->ev_subs[ev];

	if (vec_len(all_events_subs) == 0 && vec_len(ev_subs) == 0) {
		// no subscribers
		return;
	}

	if ((len = event_serialize(ev_type, obj, &data)) < 0) {
		LOG(ERR, "event_serialize: %s", strerror(-len));
		return;
	}

	e.ev_type = ev_type;
	e.payload_len = len;

	vec_foreach_ref (s, all_events_subs) {
		if (s->suppress_self_events && s->pid == cur_req_pid)
			continue;
		bufferevent_write(s->bev, &e, sizeof(e));
		bufferevent_write(s->bev, data, len);
	}
	vec_foreach_ref (s, ev_subs) {
		if (s->suppress_self_events && s->pid == cur_req_pid)
			continue;
		bufferevent_write(s->bev, &e, sizeof(e));
		bufferevent_write(s->bev, data, len);
	}

	free(data);
}

static struct api_out subscribe(const void *request, struct api_ctx *ctx) {
	const struct gr_event_subscribe_req *req = request;
	struct module_subscribers *subs;
	struct subscription sub = {
		.bev = ctx->bev,
		.pid = ctx->pid,
		.suppress_self_events = req->suppress_self_events,
	};
	struct subscription *s;
	uint16_t mod, ev;

	if (req->ev_type == GR_EVENT_ALL) {
		vec_foreach_ref (s, all_events_subs) {
			if (s->bev == ctx->bev) {
				s->suppress_self_events = req->suppress_self_events;
				return api_out(0, 0, NULL); // already subscribed
			}
		}
		vec_add(all_events_subs, sub);
		return api_out(0, 0, NULL);
	}

	mod = (req->ev_type >> 16) & 0xffff;
	ev = req->ev_type & 0xffff;
	subs = mod_subs[mod];

	if (subs == NULL) {
		mod_subs[mod] = subs = calloc(1, sizeof(*subs));
		if (subs == NULL)
			return api_out(ENOMEM, 0, NULL);
	}
	vec_foreach_ref (s, subs->ev_subs[ev]) {
		if (s->bev == ctx->bev) {
			s->suppress_self_events = req->suppress_self_events;
			return api_out(0, 0, NULL); // already subscribed
		}
	}
	vec_add(subs->ev_subs[ev], sub);

	return api_out(0, 0, NULL);
}

static struct api_out unsubscribe(const void * /*request*/, struct api_ctx *ctx) {
	unsigned i;

	i = 0;
	while (i < vec_len(all_events_subs)) {
		if (all_events_subs[i].bev == ctx->bev)
			vec_del_swap(all_events_subs, i);
		else
			i++;
	}

	for (unsigned mod = 0; mod < ARRAY_DIM(mod_subs); mod++) {
		struct module_subscribers *subs = mod_subs[mod];
		if (subs == NULL)
			continue;
		for (unsigned ev = 0; ev < ARRAY_DIM(subs->ev_subs); ev++) {
			struct subscription *ev_subs = subs->ev_subs[ev];
			i = 0;
			while (i < vec_len(ev_subs)) {
				if (ev_subs[i].bev == ctx->bev)
					vec_del_swap(ev_subs, i);
				else
					i++;
			}
		}
	}

	return api_out(0, 0, NULL);
}

static struct api_out hello(const void *request, struct api_ctx *) {
	const struct gr_hello_req *req = request;
	struct gr_hello_resp *resp;

	if (req->api_version != GR_API_VERSION) {
		LOG(WARNING,
		    "API version mismatch: server=%u client=%u (version=%s)",
		    GR_API_VERSION,
		    req->api_version,
		    req->version);
		return api_out(EBADMSG, 0, NULL);
	}

	resp = malloc(sizeof(*resp));
	if (resp == NULL)
		return api_out(ENOMEM, 0, NULL);

	resp->max_ifaces = gr_config.max_ifaces;

	return api_out(0, sizeof(*resp), resp);
}

static struct api_out ping(const void *request, struct api_ctx *ctx) {
	uint32_t len = ctx->header.payload_len;
	if (len == 0)
		return api_out(0, 0, NULL);
	void *resp = malloc(len);
	if (resp == NULL)
		return api_out(ENOMEM, 0, NULL);
	memcpy(resp, request, len);
	return api_out(0, len, resp);
}

static void disconnect_client(struct api_ctx *ctx) {
	gr_assert(ctx != NULL);
	gr_assert(ctx->bev != NULL);

	LIST_REMOVE(ctx, next);

	LOG(DEBUG, "client pid=%d disconnected", ctx->pid);

	vec_foreach (api_disconnect_cb cb, disconnect_cbs)
		cb(ctx);

	unsubscribe(NULL, ctx);
	bufferevent_free(ctx->bev);
	free(ctx);
}

void api_send(struct api_ctx *ctx, uint32_t len, const void *payload) {
	gr_assert(ctx != NULL);
	gr_assert(len != 0);
	gr_assert(payload != NULL);

	LOG(DEBUG, "pid=%d for_id=%u len=%u", ctx->pid, ctx->header.id, len);

	struct gr_api_response resp = {
		.for_id = ctx->header.id,
		.payload_len = len,
		.status = 0,
	};
	if (bufferevent_write(ctx->bev, &resp, sizeof(resp)) < 0)
		LOG(ERR, "pid=%d cannot write header", ctx->pid);
	if (bufferevent_write(ctx->bev, payload, len) < 0)
		LOG(ERR, "pid=%d cannot write payload", ctx->pid);
}

// Send a response header + optional payload together with a file descriptor via
// sendmsg(SCM_RIGHTS). The API socket is non-blocking and this control response
// is small, so a single sendmsg delivers it in the common case (the client that
// requested an fd is blocked in recvmsg with an empty socket buffer). Any bytes
// that do not fit are queued on the bufferevent; the fd has already left with the
// first bytes, so ordering is preserved and the event loop is never blocked.
static void send_response_with_fd(
	struct api_ctx *ctx,
	const struct gr_api_response *resp,
	struct api_out *out
) {
	struct bufferevent *bev = ctx->bev;
	int sock = bufferevent_getfd(bev);

	// Push out anything already queued so the fd travels with the first bytes
	// of the response and stays in stream order.
	bufferevent_flush(bev, EV_WRITE, BEV_FLUSH);

	struct iovec iov[2];
	int iovlen = 1;
	iov[0].iov_base = (void *)resp;
	iov[0].iov_len = sizeof(*resp);
	if (out->len > 0 && out->payload != NULL) {
		iov[1].iov_base = out->payload;
		iov[1].iov_len = out->len;
		iovlen = 2;
	}

	union {
		char buf[CMSG_SPACE(sizeof(int))];
		struct cmsghdr align;
	} cmsg_buf;
	memset(&cmsg_buf, 0, sizeof(cmsg_buf));
	struct msghdr msg = {
		.msg_iov = iov,
		.msg_iovlen = iovlen,
		.msg_control = cmsg_buf.buf,
		.msg_controllen = sizeof(cmsg_buf.buf),
	};
	struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
	cmsg->cmsg_level = SOL_SOCKET;
	cmsg->cmsg_type = SCM_RIGHTS;
	cmsg->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(cmsg), &out->fd, sizeof(int));

	ssize_t n;
	do {
		n = sendmsg(sock, &msg, MSG_NOSIGNAL);
	} while (n < 0 && errno == EINTR);

	close(out->fd);
	out->fd = -1;

	if (n < 0) {
		LOG(ERR, "pid=%d cannot send fd response: %s", ctx->pid, strerror(errno));
		return;
	}

	// Queue the bytes that did not fit; the bufferevent delivers them in order
	// after the fd-bearing prefix.
	size_t sent = n, pos = 0;
	for (int i = 0; i < iovlen; i++) {
		size_t end = pos + iov[i].iov_len;
		if (sent < end) {
			size_t skip = sent > pos ? sent - pos : 0;
			bufferevent_write(
				bev, (char *)iov[i].iov_base + skip, iov[i].iov_len - skip
			);
		}
		pos = end;
	}
}

static void read_cb(struct bufferevent *bev, void *priv) {
	struct evbuffer *input = bufferevent_get_input(bev);
	struct api_ctx *ctx = priv;
	void *req_payload = NULL;

	gr_assert(ctx != NULL);

	// Read header if we haven't already
	if (!ctx->header_complete) {
		if (evbuffer_get_length(input) < sizeof(ctx->header))
			return; // Wait for more data

		// Read the request header
		if (evbuffer_remove(input, &ctx->header, sizeof(ctx->header)) < 0) {
			LOG(ERR, "failed to read request header");
			goto close;
		}

		if (ctx->header.payload_len > GR_API_MAX_MSG_LEN) {
			LOG(ERR, "request payload too large: %u", ctx->header.payload_len);
			goto close;
		}

		ctx->header_complete = true;
	}

	if (evbuffer_get_length(input) < ctx->header.payload_len) {
		return; // Wait for more data
	} else if (ctx->header.payload_len > 0) {
		req_payload = malloc(ctx->header.payload_len);
		if (req_payload == NULL) {
			LOG(ERR,
			    "cannot allocate %u bytes for request payload",
			    ctx->header.payload_len);
			goto close;
		}
		if (evbuffer_remove(input, req_payload, ctx->header.payload_len) < 0) {
			LOG(ERR, "failed to read request payload");
			goto close;
		}
	}

	// Reset state for next request
	ctx->header_complete = false;

	struct api_out out = {.fd = -1};

	// We have a complete request, process it
	const struct api_handler *handler = lookup_api_handler(ctx->header.type);
	if (handler == NULL) {
		out.status = ENOTSUP;
		out.len = 0;
		out.payload = NULL;
		goto send;
	}
	if (ctx->header.payload_len < handler->req_size) {
		out.status = EMSGSIZE;
		out.len = 0;
		out.payload = NULL;
		goto send;
	}

	cur_req_pid = ctx->pid;
	out = handler->callback(req_payload, ctx);
	cur_req_pid = 0;

send:
	LOG(DEBUG,
	    "pid=%d id=%u req_type=0x%08x (%s) req_len=%u status=%d (%s) resp_len=%u",
	    ctx->pid,
	    ctx->header.id,
	    ctx->header.type,
	    handler ? handler->name : "?",
	    ctx->header.payload_len,
	    out.status,
	    strerror(out.status),
	    out.len);

	struct gr_api_response resp = {
		.for_id = ctx->header.id,
		.status = out.status,
		.payload_len = out.len,
	};

	if (out.fd >= 0) {
		send_response_with_fd(ctx, &resp, &out);
	} else {
		if (bufferevent_write(bev, &resp, sizeof(resp)) < 0)
			LOG(ERR, "failed to write header");
		if (out.len > 0) {
			gr_assert(out.payload != NULL);
			if (bufferevent_write(bev, out.payload, out.len) < 0)
				LOG(ERR, "failed to write payload");
		}
		bufferevent_flush(bev, EV_WRITE, BEV_FLUSH);
	}

	free(req_payload);
	free(out.payload);
	return;

close:
	free(req_payload);
	disconnect_client(ctx);
}

static void event_cb(struct bufferevent *, short events, void *priv) {
	struct api_ctx *ctx = priv;
	gr_assert(ctx != NULL);

	if (events & BEV_EVENT_ERROR) {
		if (errno == EPIPE)
			events |= BEV_EVENT_EOF;
		LOG(ERR, "client pid=%d %s", ctx->pid, strerror(errno));
	}

	if (events & BEV_EVENT_EOF)
		disconnect_client(priv);
}

static void accept_conn_cb(
	struct evconnlistener *,
	evutil_socket_t fd,
	struct sockaddr *,
	int /*socklen*/,
	void *priv
) {
	struct event_base *base = priv;
	struct bufferevent *bev;
	struct api_ctx *ctx;

	bev = bufferevent_socket_new(base, fd, BEV_OPT_CLOSE_ON_FREE);
	if (bev == NULL) {
		LOG(ERR, "failed to create bufferevent for fd=%d", fd);
		close(fd);
		return;
	}

	ctx = calloc(1, sizeof(*ctx));
	if (ctx == NULL) {
		LOG(ERR, "failed to allocate client context for fd=%d", fd);
		bufferevent_free(bev);
		return;
	}

	ctx->bev = bev;
	ctx->pid = socket_pid(fd);

	LOG(DEBUG, "new connection fd=%d pid=%d", fd, ctx->pid);

	bufferevent_setwatermark(
		bev, EV_READ, 0, sizeof(struct gr_api_request) + GR_API_MAX_MSG_LEN
	);
	bufferevent_setwatermark(
		bev, EV_WRITE, 0, sizeof(struct gr_api_response) + GR_API_MAX_MSG_LEN
	);
	bufferevent_setcb(bev, read_cb, NULL, event_cb, ctx);
	bufferevent_enable(bev, EV_READ | EV_WRITE);

	LIST_INSERT_HEAD(&clients, ctx, next);
}

#define SOCKET_LISTEN_BACKLOG 16
static struct evconnlistener *listener;

int api_socket_start(struct event_base *base) {
	const char *path = gr_config.api_sock_path;
	int fd;

	if ((fd = unix_listen(path)) < 0) {
		LOG(ERR, "Cannot bind API socket %s, exiting", path);
		return fd;
	}

	if (chown(path, gr_config.api_sock_uid, gr_config.api_sock_gid) < 0) {
		close(fd);
		return errno_log(errno, "API socket ownership can not be set");
	}

	if (chmod(path, gr_config.api_sock_mode) < 0) {
		close(fd);
		return errno_log(errno, "API socket permission can not be set");
	}

	listener = evconnlistener_new(
		base, accept_conn_cb, base, LEV_OPT_CLOSE_ON_FREE | LEV_OPT_REUSEABLE, 0, fd
	);
	if (listener == NULL) {
		close(fd);
		return errno_log(errno, "evconnlistener_new");
	}

	LOG(INFO, "listening on API socket %s", path);

	return 0;
}

void api_socket_stop(struct event_base *) {
	if (listener != NULL) {
		// Stop listening for new connections.
		evconnlistener_free(listener);
		listener = NULL;
	}

	// Gracefully disconnect all clients.
	struct api_ctx *ctx, *tmp;
	LIST_FOREACH_SAFE (ctx, &clients, next, tmp)
		disconnect_client(ctx);
}

RTE_INIT(init) {
	api_handler(GR_EVENT_SUBSCRIBE, subscribe);
	api_handler(GR_EVENT_UNSUBSCRIBE, unsubscribe);
	api_handler(GR_HELLO, hello);
	api_handler(GR_PING, ping);
}
