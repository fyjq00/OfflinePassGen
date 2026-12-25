# Keep kotlinx.serialization serializers for data and sync wire protocols
-keepattributes *Annotation*, InnerClasses
-dontnote kotlinx.serialization.AnnotationsKt
-keepclassmembers class kotlinx.serialization.json.** {
    *** Companion;
}
-keepclasseswithmembers class kotlinx.serialization.json.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keep,includedescriptorclasses class com.offline.passgen.data.**$$serializer { *; }
-keepclassmembers class com.offline.passgen.data.** {
    *** Companion;
}
-keepclasseswithmembers class com.offline.passgen.data.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keep,includedescriptorclasses class com.offline.passgen.sync.**$$serializer { *; }
-keepclassmembers class com.offline.passgen.sync.** {
    *** Companion;
}
-keepclasseswithmembers class com.offline.passgen.sync.** {
    kotlinx.serialization.KSerializer serializer(...);
}
