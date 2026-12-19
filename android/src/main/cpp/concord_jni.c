#include <jni.h>
#include <pthread.h>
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
static pthread_key_t g_detach_key;
static pthread_once_t g_detach_key_once = PTHREAD_ONCE_INIT;
static bool g_detach_key_ready = false;
static jclass g_platform_cls = NULL;
static jmethodID g_protect_mid = NULL;
static jmethodID g_resolve_uid_mid = NULL;
static jmethodID g_resolve_package_mid = NULL;
static jclass g_callback_cls = NULL;
static jmethodID g_on_message_mid = NULL;

static void detach_thread_destructor(void *value) {
    (void)value;
    if (g_vm) {
        (*g_vm)->DetachCurrentThread(g_vm);
    }
}

static void init_detach_key(void) {
    g_detach_key_ready = (pthread_key_create(&g_detach_key, detach_thread_destructor) == 0);
}

static JNIEnv *attach_daemon_with_cleanup(void) {
    if (!g_vm) return NULL;
    pthread_once(&g_detach_key_once, init_detach_key);
    if (!g_detach_key_ready) return NULL;
    JNIEnv *env = NULL;
    if ((*g_vm)->AttachCurrentThreadAsDaemon(g_vm, &env, NULL) != JNI_OK) {
        return NULL;
    }
    if (pthread_setspecific(g_detach_key, (void *)1) != 0) {
        (*g_vm)->DetachCurrentThread(g_vm);
        return NULL;
    }
    return env;
}

static JNIEnv *get_env(void) {
    if (!g_vm) return NULL;
    JNIEnv *env = NULL;
    jint rc = (*g_vm)->GetEnv(g_vm, (void **)&env, JNI_VERSION_1_6);
    if (rc == JNI_OK) return env;
    if (rc == JNI_EDETACHED) {
        return attach_daemon_with_cleanup();
    }
    return NULL;
}

static void clear_exception(JNIEnv *env) {
    if (env && (*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
    }
}

static void on_core_thread_start(void *context) {
    (void)context;
    (void)attach_daemon_with_cleanup();
}

static bool host_protect(void *context, int32_t fd) {
    if (!context || !g_protect_mid) return false;
    JNIEnv *env = get_env();
    if (!env) return false;
    jboolean ok = (*env)->CallBooleanMethod(env, (jobject)context, g_protect_mid, (jint)fd);
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        ok = JNI_FALSE;
    }
    return ok == JNI_TRUE;
}

static int32_t host_resolve_uid(void *context, int32_t protocol, const char *source, const char *target) {
    if (!context || !g_resolve_uid_mid || !source || !target) return -1;
    JNIEnv *env = get_env();
    if (!env) return -1;
    jint uid = -1;
    jstring jsrc = (*env)->NewStringUTF(env, source);
    if (!jsrc) {
        clear_exception(env);
        return -1;
    }
    jstring jdst = (*env)->NewStringUTF(env, target);
    if (!jdst) {
        clear_exception(env);
        (*env)->DeleteLocalRef(env, jsrc);
        return -1;
    }
    uid = (*env)->CallIntMethod(env, (jobject)context, g_resolve_uid_mid, (jint)protocol, jsrc, jdst);
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        uid = -1;
    }
    (*env)->DeleteLocalRef(env, jsrc);
    (*env)->DeleteLocalRef(env, jdst);
    return (int32_t)uid;
}

static size_t host_resolve_package(void *context, int32_t uid, uint8_t *buffer, size_t capacity) {
    if (!context || !g_resolve_package_mid) return 0;
    JNIEnv *env = get_env();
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
        } else {
            clear_exception(env);
        }
        (*env)->DeleteLocalRef(env, jpkg);
    }
    return out_len;
}

static void release_global_ref(void *context) {
    if (!context || !g_vm) return;
    JNIEnv *env = get_env();
    if (env) {
        (*env)->DeleteGlobalRef(env, (jobject)context);
    }
}

static bool deliver_callback(void *context, const uint8_t *data, size_t len) {
    if (!context || !g_on_message_mid) return false;
    JNIEnv *env = get_env();
    if (!env) return false;
    jbyteArray arr = (*env)->NewByteArray(env, (jsize)len);
    if (!arr) {
        clear_exception(env);
        return false;
    }
    if (len > 0 && data) {
        (*env)->SetByteArrayRegion(env, arr, 0, (jsize)len, (const jbyte *)data);
        if ((*env)->ExceptionCheck(env)) {
            (*env)->ExceptionClear(env);
            (*env)->DeleteLocalRef(env, arr);
            return false;
        }
    }
    jboolean keep = (*env)->CallBooleanMethod(env, (jobject)context, g_on_message_mid, arr);
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        keep = JNI_FALSE;
    }
    (*env)->DeleteLocalRef(env, arr);
    return keep == JNI_TRUE;
}

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    (void)reserved;
    g_vm = vm;
    pthread_once(&g_detach_key_once, init_detach_key);
    if (!g_detach_key_ready) {
        return JNI_ERR;
    }
    JNIEnv *env = NULL;
    if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK) {
        return JNI_ERR;
    }
    jclass p_local = (*env)->FindClass(env, "io/github/oviron/libconcord/PlatformHost");
    if (!p_local) {
        clear_exception(env);
        return JNI_ERR;
    }
    jclass p_global = (jclass)(*env)->NewGlobalRef(env, p_local);
    (*env)->DeleteLocalRef(env, p_local);
    if (!p_global) {
        clear_exception(env);
        return JNI_ERR;
    }
    jmethodID protect_mid = (*env)->GetMethodID(env, p_global, "protect", "(I)Z");
    if (!protect_mid) {
        clear_exception(env);
        (*env)->DeleteGlobalRef(env, p_global);
        return JNI_ERR;
    }
    jmethodID uid_mid = (*env)->GetMethodID(env, p_global, "resolveUid", "(ILjava/lang/String;Ljava/lang/String;)I");
    if (!uid_mid) {
        clear_exception(env);
        (*env)->DeleteGlobalRef(env, p_global);
        return JNI_ERR;
    }
    jmethodID pkg_mid = (*env)->GetMethodID(env, p_global, "resolvePackage", "(I)Ljava/lang/String;");
    if (!pkg_mid) {
        clear_exception(env);
        (*env)->DeleteGlobalRef(env, p_global);
        return JNI_ERR;
    }

    jclass c_local = (*env)->FindClass(env, "io/github/oviron/libconcord/SessionCallback");
    if (!c_local) {
        clear_exception(env);
        (*env)->DeleteGlobalRef(env, p_global);
        return JNI_ERR;
    }
    jclass c_global = (jclass)(*env)->NewGlobalRef(env, c_local);
    (*env)->DeleteLocalRef(env, c_local);
    if (!c_global) {
        clear_exception(env);
        (*env)->DeleteGlobalRef(env, p_global);
        return JNI_ERR;
    }
    jmethodID msg_mid = (*env)->GetMethodID(env, c_global, "onMessage", "([B)Z");
    if (!msg_mid) {
        clear_exception(env);
        (*env)->DeleteGlobalRef(env, c_global);
        (*env)->DeleteGlobalRef(env, p_global);
        return JNI_ERR;
    }

    g_platform_cls = p_global;
    g_protect_mid = protect_mid;
    g_resolve_uid_mid = uid_mid;
    g_resolve_package_mid = pkg_mid;
    g_callback_cls = c_global;
    g_on_message_mid = msg_mid;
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
        return (jint)concord_set_platform_host(NULL);
    }
    jobject global = (*env)->NewGlobalRef(env, host);
    if (!global) {
        clear_exception(env);
        return -1;
    }
    ConcordPlatformHost c_host = {
        .context = (void *)global,
        .protect = host_protect,
        .resolve_uid = host_resolve_uid,
        .resolve_package = host_resolve_package,
        .release = release_global_ref,
    };
    /* Ownership of `global` always moves to Rust: CHost::drop calls release_global_ref
     * even when the core is not running and concord_set_platform_host returns -1. */
    return (jint)concord_set_platform_host(&c_host);
}

JNIEXPORT jlong JNICALL
Java_io_github_oviron_libconcord_Concord_nativeOpenCallback(JNIEnv *env, jobject thiz, jobject callback) {
    (void)thiz;
    if (!callback) return 0;
    jobject global = (*env)->NewGlobalRef(env, callback);
    if (!global) {
        clear_exception(env);
        return 0;
    }
    return (jlong)concord_open_callback(deliver_callback, (void *)global, release_global_ref);
}

JNIEXPORT jint JNICALL
Java_io_github_oviron_libconcord_Concord_nativeSend(JNIEnv *env, jobject thiz, jlong session, jbyteArray data) {
    (void)thiz;
    if (!data) return 0;
    jsize len = (*env)->GetArrayLength(env, data);
    jbyte *bytes = (*env)->GetByteArrayElements(env, data, NULL);
    if (!bytes && len > 0) {
        clear_exception(env);
        return 0;
    }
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
