#include <jni.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    void *context;
    bool (*protect)(void *context, int32_t fd);
    int32_t (*resolve_uid)(void *context, int32_t protocol, const char *source, const char *target);
    size_t (*resolve_package)(void *context, int32_t uid, uint8_t *buffer, size_t capacity);
    void (*release)(void *context);
} ConcordPlatformHost;

extern int32_t concord_start(void (*on_thread_start)(void *context), void *context);
extern int32_t concord_set_platform_host(const ConcordPlatformHost *host);
extern uint64_t concord_open_callback(
    bool (*deliver)(void *context, const uint8_t *data, size_t len),
    void *context,
    void (*release)(void *context)
);
extern int32_t concord_send(uint64_t session, const uint8_t *data, size_t len);
extern void concord_close(uint64_t session);
extern uint64_t concord_adopt_fd(int32_t fd);

static JavaVM *g_vm = NULL;
static jclass g_platform_cls = NULL;
static jmethodID g_protect_mid = NULL;
static jmethodID g_resolve_uid_mid = NULL;
static jmethodID g_resolve_package_mid = NULL;
static jclass g_callback_cls = NULL;
static jmethodID g_on_message_mid = NULL;

static JNIEnv *get_env(bool *did_attach) {
    *did_attach = false;
    if (!g_vm) return NULL;
    JNIEnv *env = NULL;
    jint rc = (*g_vm)->GetEnv(g_vm, (void **)&env, JNI_VERSION_1_6);
    if (rc == JNI_OK) return env;
    if (rc == JNI_EDETACHED) {
        if ((*g_vm)->AttachCurrentThreadAsDaemon(g_vm, &env, NULL) == JNI_OK) {
            *did_attach = true;
            return env;
        }
    }
    return NULL;
}

static void on_core_thread_start(void *context) {
    (void)context;
    if (!g_vm) return;
    JNIEnv *env = NULL;
    (*g_vm)->AttachCurrentThreadAsDaemon(g_vm, &env, NULL);
}

static bool host_protect(void *context, int32_t fd) {
    if (!context || !g_protect_mid) return false;
    bool attached = false;
    JNIEnv *env = get_env(&attached);
    if (!env) return false;
    jboolean ok = (*env)->CallBooleanMethod(env, (jobject)context, g_protect_mid, (jint)fd);
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        ok = JNI_FALSE;
    }
    if (attached) (*g_vm)->DetachCurrentThread(g_vm);
    return ok == JNI_TRUE;
}

static int32_t host_resolve_uid(void *context, int32_t protocol, const char *source, const char *target) {
    if (!context || !g_resolve_uid_mid || !source || !target) return -1;
    bool attached = false;
    JNIEnv *env = get_env(&attached);
    if (!env) return -1;
    jstring jsrc = (*env)->NewStringUTF(env, source);
    jstring jdst = (*env)->NewStringUTF(env, target);
    jint uid = -1;
    if (jsrc && jdst) {
        uid = (*env)->CallIntMethod(env, (jobject)context, g_resolve_uid_mid, (jint)protocol, jsrc, jdst);
        if ((*env)->ExceptionCheck(env)) {
            (*env)->ExceptionClear(env);
            uid = -1;
        }
    }
    if (jsrc) (*env)->DeleteLocalRef(env, jsrc);
    if (jdst) (*env)->DeleteLocalRef(env, jdst);
    if (attached) (*g_vm)->DetachCurrentThread(g_vm);
    return (int32_t)uid;
}

static size_t host_resolve_package(void *context, int32_t uid, uint8_t *buffer, size_t capacity) {
    if (!context || !g_resolve_package_mid) return 0;
    bool attached = false;
    JNIEnv *env = get_env(&attached);
    if (!env) return 0;
    jstring jpkg = (jstring)(*env)->CallObjectMethod(env, (jobject)context, g_resolve_package_mid, (jint)uid);
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        jpkg = NULL;
    }
    size_t out_len = 0;
    if (jpkg) {
        const char *utf = (*env)->GetStringUTFChars(env, jpkg, NULL);
        if (utf) {
            out_len = strlen(utf);
            if (buffer && out_len <= capacity) {
                memcpy(buffer, utf, out_len);
            }
            (*env)->ReleaseStringUTFChars(env, jpkg, utf);
        }
        (*env)->DeleteLocalRef(env, jpkg);
    }
    if (attached) (*g_vm)->DetachCurrentThread(g_vm);
    return out_len;
}

static void release_global_ref(void *context) {
    if (!context || !g_vm) return;
    bool attached = false;
    JNIEnv *env = get_env(&attached);
    if (env) {
        (*env)->DeleteGlobalRef(env, (jobject)context);
    }
    if (attached) (*g_vm)->DetachCurrentThread(g_vm);
}

static bool deliver_callback(void *context, const uint8_t *data, size_t len) {
    if (!context || !g_on_message_mid) return false;
    bool attached = false;
    JNIEnv *env = get_env(&attached);
    if (!env) return false;
    jbyteArray arr = (*env)->NewByteArray(env, (jsize)len);
    if (!arr) {
        if (attached) (*g_vm)->DetachCurrentThread(g_vm);
        return false;
    }
    if (len > 0 && data) {
        (*env)->SetByteArrayRegion(env, arr, 0, (jsize)len, (const jbyte *)data);
    }
    jboolean keep = (*env)->CallBooleanMethod(env, (jobject)context, g_on_message_mid, arr);
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        keep = JNI_FALSE;
    }
    (*env)->DeleteLocalRef(env, arr);
    if (attached) (*g_vm)->DetachCurrentThread(g_vm);
    return keep == JNI_TRUE;
}

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    (void)reserved;
    g_vm = vm;
    JNIEnv *env = NULL;
    if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK) {
        return JNI_ERR;
    }
    jclass p_local = (*env)->FindClass(env, "io/github/oviron/libconcord/PlatformHost");
    if (!p_local) return JNI_ERR;
    g_platform_cls = (jclass)(*env)->NewGlobalRef(env, p_local);
    (*env)->DeleteLocalRef(env, p_local);
    g_protect_mid = (*env)->GetMethodID(env, g_platform_cls, "protect", "(I)Z");
    g_resolve_uid_mid = (*env)->GetMethodID(env, g_platform_cls, "resolveUid", "(ILjava/lang/String;Ljava/lang/String;)I");
    g_resolve_package_mid = (*env)->GetMethodID(env, g_platform_cls, "resolvePackage", "(I)Ljava/lang/String;");
    if (!g_protect_mid || !g_resolve_uid_mid || !g_resolve_package_mid) return JNI_ERR;

    jclass c_local = (*env)->FindClass(env, "io/github/oviron/libconcord/SessionCallback");
    if (!c_local) return JNI_ERR;
    g_callback_cls = (jclass)(*env)->NewGlobalRef(env, c_local);
    (*env)->DeleteLocalRef(env, c_local);
    g_on_message_mid = (*env)->GetMethodID(env, g_callback_cls, "onMessage", "([B)Z");
    if (!g_on_message_mid) return JNI_ERR;

    return JNI_VERSION_1_6;
}

JNIEXPORT jint JNICALL
Java_io_github_oviron_libconcord_Concord_nativeStart(JNIEnv *env, jobject thiz) {
    (void)env;
    (void)thiz;
    return (jint)concord_start(on_core_thread_start, NULL);
}

JNIEXPORT jint JNICALL
Java_io_github_oviron_libconcord_Concord_nativeSetPlatformHost(JNIEnv *env, jobject thiz, jobject host) {
    (void)thiz;
    if (!host) {
        return -1;
    }
    jobject global = (*env)->NewGlobalRef(env, host);
    if (!global) return -1;
    ConcordPlatformHost c_host = {
        .context = (void *)global,
        .protect = host_protect,
        .resolve_uid = host_resolve_uid,
        .resolve_package = host_resolve_package,
        .release = release_global_ref,
    };
    int32_t rc = concord_set_platform_host(&c_host);
    if (rc != 0) {
        (*env)->DeleteGlobalRef(env, global);
    }
    return (jint)rc;
}

JNIEXPORT jlong JNICALL
Java_io_github_oviron_libconcord_Concord_nativeOpenCallback(JNIEnv *env, jobject thiz, jobject callback) {
    (void)thiz;
    if (!callback) return 0;
    jobject global = (*env)->NewGlobalRef(env, callback);
    if (!global) return 0;
    return (jlong)concord_open_callback(deliver_callback, (void *)global, release_global_ref);
}

JNIEXPORT jint JNICALL
Java_io_github_oviron_libconcord_Concord_nativeSend(JNIEnv *env, jobject thiz, jlong session, jbyteArray data) {
    (void)thiz;
    if (!data) return 0;
    jsize len = (*env)->GetArrayLength(env, data);
    jbyte *bytes = (*env)->GetByteArrayElements(env, data, NULL);
    if (!bytes && len > 0) return 0;
    int32_t rc = concord_send((uint64_t)session, (const uint8_t *)bytes, (size_t)len);
    if (bytes) (*env)->ReleaseByteArrayElements(env, data, bytes, JNI_ABORT);
    return (jint)rc;
}

JNIEXPORT void JNICALL
Java_io_github_oviron_libconcord_Concord_nativeClose(JNIEnv *env, jobject thiz, jlong session) {
    (void)env;
    (void)thiz;
    concord_close((uint64_t)session);
}

JNIEXPORT jlong JNICALL
Java_io_github_oviron_libconcord_Concord_nativeAdoptFd(JNIEnv *env, jobject thiz, jint fd) {
    (void)env;
    (void)thiz;
    return (jlong)concord_adopt_fd((int32_t)fd);
}
