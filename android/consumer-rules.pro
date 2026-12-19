# libconcord JNI surface — libconcord-jni.so resolves these classes and methods via FindClass / GetMethodID.
-keep interface io.github.oviron.libconcord.PlatformHost { *; }
-keep interface io.github.oviron.libconcord.SessionCallback { *; }
-keep class io.github.oviron.libconcord.Concord { *; }
