#include <jni.h>
extern void crimson_step(double *, double, double, double, int);

JNIEXPORT void JNICALL
Java_io_github_yawasau_speedbackup_webview_CrimsonNative_step(
        JNIEnv *env, jobject self, jdoubleArray values, jdouble time,
        jdouble x, jdouble y, jboolean down) {
    if (!values || (*env)->GetArrayLength(env, values) != 16) return;
    jdouble state[16];
    (*env)->GetDoubleArrayRegion(env, values, 0, 16, state);
    if ((*env)->ExceptionCheck(env)) return;
    crimson_step(state, time, x, y, down);
    (*env)->SetDoubleArrayRegion(env, values, 0, 16, state);
}
