# Keep kotlinx.serialization models and serializers for data and sync wire protocols
-keepattributes *Annotation*, InnerClasses
-dontnote kotlinx.serialization.AnnotationsKt
-keepclassmembers class kotlinx.serialization.json.** {
    *** Companion;
}
-keepclasseswithmembers class kotlinx.serialization.json.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keep class com.offline.passgen.data.** { *; }
-keep class com.offline.passgen.sync.** { *; }
-keep,includedescriptorclasses class com.offline.passgen.data.**$$serializer { *; }
-keep,includedescriptorclasses class com.offline.passgen.sync.**$$serializer { *; }
