#ifndef UTILS_H
#define UTILS_H

#include <stdio.h>
#include <stdbool.h>
#include <stdint.h>
#include <assert.h>

#define COUNT_OF(arr) (sizeof(arr)/sizeof(arr[0]))

#define ARRAY_INIT_CAP 2
#define ARRAY(T)                                                               \
  struct {                                                                     \
    size_t length;                                                             \
    size_t capacity;                                                           \
    T *data;                                                                  \
  }

#define array_append(array, item)                                              \
  do {                                                                         \
    if ((array)->capacity < (array)->length + 1) {                             \
      (array)->capacity =                                                      \
          ((array)->capacity == 0) ? ARRAY_INIT_CAP : (array)->capacity * 1.5; \
      void* ptr = realloc(                                                     \
          (array)->data, (array)->capacity * sizeof(*(array)->data));        \
      assert(ptr != NULL);                                                     \
      (array)->data = ptr;                                                    \
    }                                                                          \
    (array)->data[(array)->length++] = (item);                                \
  } while (0)

#define array_appends(array, items, item_count)                               \
  do {                                                                        \
   for (int _i = 0; _i<(item_count); _i++) array_append((array), (items)[_i]);    \
  } while (0)

#define array_reset(array) \
    do { \
        (array)->length = 0; \
        (array)->capacity = 0; \
        (array)->data = NULL; \
   } while (0)

#define array_free(array) free((array)->data)

typedef struct {
	size_t size;
	void* data;
} Buffer;

void buffer_print(FILE* f, size_t size, void* buffer);
Buffer buffer_from_file(const char* file_path);

typedef struct {
	int i;
	int argc;
	char** argv;
} Args;

const char* args_next(Args* args);

typedef ARRAY(char*) StringList;

typedef struct {
	size_t length;
	const char* data;
} Token;

// Returns the text before delim and advances *data / *length past it
Token chop_by_delim(const char** data, size_t* length, char delim);

bool file_exists(const char* path);
bool folder_exists(const char* path);

char* normalise_path(const char* path);

#endif