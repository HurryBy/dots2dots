buildscript {
    repositories {
        maven { url = uri("https://maven.aliyun.com/repository/google") }
        maven { url = uri("https://maven.aliyun.com/repository/central") }
        google()
        mavenCentral()
    }
    dependencies {
        classpath("com.android.tools.build:gradle:8.9.1")
        classpath("org.jetbrains.kotlin:kotlin-gradle-plugin:2.2.10")
    }
}

allprojects {
    repositories {
        maven { url = uri("https://maven.aliyun.com/repository/google") }
        maven { url = uri("https://maven.aliyun.com/repository/central") }
        google()
        mavenCentral()
    }
    configurations.configureEach {
        resolutionStrategy.eachDependency {
            // Tauri's generated file follows the newest AndroidX release.
            // Pin this family together to the SDK-35-compatible release.
            if (requested.group == "androidx.lifecycle") {
                useVersion("2.9.4")
                because("The shipped Android app targets the reproducible API 35 toolchain")
            }
        }
    }
}

// Keep both the app and Tauri's Android library on the same reproducible SDK.
subprojects {
    afterEvaluate {
        extensions.findByType(com.android.build.gradle.BaseExtension::class.java)?.apply {
            compileSdkVersion(35)
            buildToolsVersion("35.0.0")
        }
    }
}

tasks.register("clean").configure {
    delete("build")
}

