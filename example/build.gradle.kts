plugins { id("com.android.application") version "9.4.0" }

android {
    namespace = "com.example.fastroot"
    compileSdk = 37
    defaultConfig {
        applicationId = "com.example.fastroot"
        minSdk = 28
        targetSdk = 37
        ndk { abiFilters += "arm64-v8a" }
    }
    // Android runs a program only from the native library folder, and only when it is a real file there.
    packaging { jniLibs { useLegacyPackaging = true } }
}
