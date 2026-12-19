#pragma once
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
enum { SHADOWHOOK_MODE_SHARED = 0 };
class ShadowhookStackScope {
 public:
  ShadowhookStackScope(void *) {}
  ~ShadowhookStackScope() {}
};
#define SHADOWHOOK_STACK_SCOPE() ShadowhookStackScope shadowhook_stack_scope_obj(nullptr)
extern "C" {
int shadowhook_init(int, bool);
int shadowhook_get_errno(void);
const char *shadowhook_to_errmsg(int);
void *shadowhook_hook_sym_name(const char *, const char *, void *, void **);
void shadowhook_pop_stack(void *);
}
