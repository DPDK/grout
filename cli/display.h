// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Robin Jarry

#pragma once

#include <stdbool.h>
#include <stdio.h>

// Maximum number of columns in a table.
#define GR_TABLE_MAX_COLS 16

// Display flags control text alignment and JSON value types.
// Alignment flags are mutually exclusive. JSON type flags can be OR'd
// with alignment.
typedef enum {
	GR_DISP_LEFT = 0,
	GR_DISP_RIGHT = 1,
	GR_DISP_INT = 1 << 1,
	GR_DISP_FLOAT = 1 << 2,
	GR_DISP_BOOL = 1 << 3,
	GR_DISP_STR_ARRAY = 1 << 4,
} gr_display_flags_t;

// Enable/disable JSON output.
void gr_display_set_json(bool enabled);

// Return true if JSON output is enabled.
bool gr_display_json_enabled(void);

struct gr_table;

// Allocate a new table. Rows are buffered until the first screenful
// to determine optimal column widths, then printed immediately.
struct gr_table *gr_table_new(void);

// Enable/disable human readable numbers.
void gr_table_set_human_readable(struct gr_table *, bool human);

// Append a column definition. Must be called before any row is printed. Returns column index.
unsigned gr_table_column(struct gr_table *, const char *name, gr_display_flags_t flags);

// Set a cell value in the current row by column index (0-based).
void gr_table_cell(struct gr_table *, unsigned col, const char *fmt, ...)
	__attribute__((format(printf, 3, 4)));

// Print the current row. Returns -1 if output was aborted (broken pipe).
int gr_table_print_row(struct gr_table *);

// Flush any buffered rows and free the table.
void gr_table_free(struct gr_table *);

struct gr_object;

// Allocate a new structured key-value output context.
// Renders as plain text or JSON depending on the global json flag.
// If bufp is NULL, output goes to stdout. If bufp is non-NULL,
// output is written to a dynamically allocated buffer and *bufp
// is set on gr_object_free (caller must free).
struct gr_object *gr_object_new(char **bufp);

// Allocate a new structured key-value output context writing to the given stream.
struct gr_object *gr_object_new_fp(FILE *fp);

// Enable/disable human readable numbers.
void gr_object_set_human_readable(struct gr_object *, bool human);

// Set text mode separators (default: ": " between key/value, "\n" between fields).
// Only affects text output, JSON is unchanged.
void gr_object_set_separators(struct gr_object *, const char *kv_sep, const char *field_sep);

// Add a field. Printf-formats the value into an internal buffer.
void gr_object_field(
	struct gr_object *,
	const char *key,
	gr_display_flags_t flags,
	const char *fmt,
	...
) __attribute__((format(printf, 4, 5)));

// Add a literal item to an array. Printf-formats the value into an internal buffer.
void gr_object_array_item(struct gr_object *o, gr_display_flags_t flags, const char *fmt, ...)
	__attribute__((format(printf, 3, 4)));

// Open a sub-object under the given key.
void gr_object_open(struct gr_object *, const char *key);

// Close the current sub-object.
void gr_object_close(struct gr_object *);

// Open an array under the given key.
void gr_object_array_open(struct gr_object *, const char *key);

// Close the current array.
void gr_object_array_close(struct gr_object *);

// Flush output and free.
void gr_object_free(struct gr_object *);
