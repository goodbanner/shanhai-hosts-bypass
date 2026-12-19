#pragma once
#include <cstdio>
#include <cstdarg>
enum { ANDROID_LOG_INFO = 4, ANDROID_LOG_ERROR = 6 };
static inline int __android_log_print(int prio, const char *tag, const char *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    fprintf(stderr, "[%s] ", tag);
    int r = vfprintf(stderr, fmt, ap);
    va_end(ap); fputc('\n', stderr);
    return r;
}
