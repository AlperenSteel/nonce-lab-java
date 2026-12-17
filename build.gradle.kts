plugins {
    id("java")
}

group = "dev.alperen"
version = "1.0-SNAPSHOT"

repositories {
    mavenCentral()
}

dependencies {
    testImplementation(platform("org.junit:junit-bom:6.0.0"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
    implementation("org.bouncycastle:bcprov-jdk18on:1.85.2") // secp256k1 ve ECDSA için
    implementation("com.google.code.gson:gson:2.13.1")
}


tasks.test {
    useJUnitPlatform()
}
