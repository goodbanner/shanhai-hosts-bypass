#pragma once
#include <cstdint>
typedef int32_t jint;
typedef int64_t jlong;
typedef uint8_t jboolean;
typedef unsigned char jbyte;
typedef unsigned short jchar;
typedef short jshort;
typedef float jfloat;
typedef double jdouble;
typedef int32_t jsize;
typedef void *jobject;
typedef void *jclass;
typedef void *jstring;
typedef void *jarray;
typedef void *jobjectArray;
typedef void *jintArray;
typedef void *jmethodID;
typedef void *jfieldID;
typedef void *jthrowable;
struct JNINativeMethod { const char *name; const char *signature; void *fnPtr; };
struct JNIEnv {
    const char *GetStringUTFChars(jstring, jboolean *) { return nullptr; }
    void ReleaseStringUTFChars(jstring, const char *) {}
};
