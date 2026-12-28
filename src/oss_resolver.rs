//! Adaptive 5-Ecosystem Open-Source & 3rd-Party SDK Resolver, Custom Catalog Loader,
//! Heuristic Detector, Surgical Stripper (`--oss-strip` + No-Op Shim), & Package Fetcher.
//!
//! Supported ecosystems: Maven/Gradle (Android/JVM), SwiftPM/CocoaPods (Apple iOS/macOS),
//! NuGet (.NET/Unity), CMakeNative (C/C++), and DartPub (Flutter/Dart).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zip::ZipArchive;

const MAX_GRAFT_FILES_PER_LIB: usize = 64;
const MAX_GRAFT_TOTAL_BYTES: usize = 16 * 1024 * 1024;
const MAX_CACHE_SCAN_BYTES: usize = 4 * 1024 * 1024;
const MAX_VERSION_PROBE_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum OssPolicy {
    #[default]
    Auto,
    Replace,
    Graft,
    Stub,
    Decompile,
}

impl OssPolicy {
    pub fn parse(text: &str) -> Result<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "replace" => Ok(Self::Replace),
            "graft" => Ok(Self::Graft),
            "stub" => Ok(Self::Stub),
            "decompile" | "full" => Ok(Self::Decompile),
            other => bail!(
                "unsupported oss-policy {other:?}: expected auto, replace, graft, stub, or decompile"
            ),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Replace => "replace",
            Self::Graft => "graft",
            Self::Stub => "stub",
            Self::Decompile => "decompile",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OssEcosystem {
    MavenGradle,
    NuGet,
    CMakeNative,
    DartPub,
    PythonPip,
    LuaRock,
    SwiftPmCocoaPods,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OssResolutionStrategy {
    PackageReplaced,
    SourceGrafted {
        grafted_files: usize,
        modified_items: usize,
    },
    ApiStubEmitted {
        stub_file: String,
    },
    AstDecompiled,
    StrippedWithNoopShim {
        shim_files: Vec<String>,
        stripped_manifest_items: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ItemDisposition {
    #[default]
    AppCode,
    ModifiedOss(String),
    ThirdPartyDecompile(String),
    SkipUnmodifiedOss(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectedOssLibrary {
    pub id: String,
    pub display_name: String,
    pub ecosystem: OssEcosystem,
    #[serde(default)]
    pub category: String,
    pub detected_version: Option<String>,
    pub package_coord: String,
    pub confidence: String,
    pub evidence: Vec<String>,
    pub matched_prefixes: Vec<String>,
    pub modified_items: Vec<String>,
    pub strategy: OssResolutionStrategy,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeuristicSdkCandidate {
    pub package_prefix: String,
    pub class_count: usize,
    pub sample_classes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct OssResolutionReport {
    pub policy: String,
    pub app_namespaces: Vec<String>,
    pub detected_libraries: Vec<DetectedOssLibrary>,
    pub skipped_unmodified_items: usize,
    pub modified_oss_items: usize,
    pub grafted_files: Vec<String>,
    pub emitted_manifests: Vec<String>,
    #[serde(default)]
    pub stripped_libraries: Vec<String>,
    #[serde(default)]
    pub heuristic_third_party: Vec<HeuristicSdkCandidate>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomCatalogEntry {
    pub id: String,
    pub display_name: String,
    pub ecosystem: OssEcosystem,
    pub package_coord: String,
    #[serde(default)]
    pub category: String,
    pub prefixes: Vec<String>,
    #[serde(default)]
    pub native_stems: Vec<String>,
    #[serde(default)]
    pub version_markers: Vec<String>,
    #[serde(default)]
    pub crypto_expected: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OssStripReport {
    pub stripped_ids: Vec<String>,
    pub shim_files_emitted: Vec<String>,
    pub manifest_entries_removed: usize,
    pub sources_cleaned: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OssFetchEntry {
    pub id: String,
    pub ecosystem: OssEcosystem,
    pub package_coord: String,
    pub url: Option<String>,
    pub local_cache_hit: Option<String>,
    pub downloaded_path: Option<String>,
    pub sha256: Option<String>,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OssFetchReport {
    pub status: String,
    pub total_libraries: usize,
    pub local_hits: usize,
    pub downloaded_count: usize,
    pub entries: Vec<OssFetchEntry>,
    pub manifest_path: Option<String>,
    pub scripts_emitted: Vec<String>,
}

struct CatalogEntry {
    id: &'static str,
    display_name: &'static str,
    ecosystem: OssEcosystem,
    category: &'static str,
    package_coord: &'static str,
    prefixes: &'static [&'static str],
    native_stems: &'static [&'static str],
    version_markers: &'static [&'static str],
    crypto_expected: bool,
}

macro_rules! sdk {
    ($id:expr, $name:expr, $eco:expr, $cat:expr, $coord:expr, $pfx:expr) => {
        CatalogEntry {
            id: $id,
            display_name: $name,
            ecosystem: $eco,
            category: $cat,
            package_coord: $coord,
            prefixes: $pfx,
            native_stems: &[],
            version_markers: &[],
            crypto_expected: false,
        }
    };
    ($id:expr, $name:expr, $eco:expr, $cat:expr, $coord:expr, $pfx:expr, stems: $stems:expr) => {
        CatalogEntry {
            id: $id,
            display_name: $name,
            ecosystem: $eco,
            category: $cat,
            package_coord: $coord,
            prefixes: $pfx,
            native_stems: $stems,
            version_markers: &[],
            crypto_expected: false,
        }
    };
    ($id:expr, $name:expr, $eco:expr, $cat:expr, $coord:expr, $pfx:expr, ver: $ver:expr, crypto: $cr:expr) => {
        CatalogEntry {
            id: $id,
            display_name: $name,
            ecosystem: $eco,
            category: $cat,
            package_coord: $coord,
            prefixes: $pfx,
            native_stems: &[],
            version_markers: $ver,
            crypto_expected: $cr,
        }
    };
}

const CATALOG: &[CatalogEntry] = &[
    // --- JVM / Android (Maven/Gradle) — Ads, Analytics, Vision, Media, UI, Core ---
    sdk!(
        "google_admob",
        "Google AdMob / Play Services Ads",
        OssEcosystem::MavenGradle,
        "ads",
        "com.google.android.gms:play-services-ads:23.0.0",
        &["com.google.android.gms.ads.", "com.google.ads."]
    ),
    sdk!(
        "firebase_analytics",
        "Firebase Analytics",
        OssEcosystem::MavenGradle,
        "analytics",
        "com.google.firebase:firebase-analytics:21.5.0",
        &[
            "com.google.firebase.analytics.",
            "com.google.android.gms.measurement."
        ]
    ),
    sdk!(
        "firebase_crashlytics",
        "Firebase Crashlytics",
        OssEcosystem::MavenGradle,
        "analytics",
        "com.google.firebase:firebase-crashlytics:18.6.2",
        &["com.google.firebase.crashlytics."]
    ),
    sdk!(
        "firebase_messaging",
        "Firebase Cloud Messaging",
        OssEcosystem::MavenGradle,
        "analytics",
        "com.google.firebase:firebase-messaging:23.4.1",
        &["com.google.firebase.messaging.", "com.google.firebase.iid."]
    ),
    sdk!(
        "firebase_auth",
        "Firebase Authentication",
        OssEcosystem::MavenGradle,
        "core",
        "com.google.firebase:firebase-auth:22.3.1",
        &["com.google.firebase.auth."]
    ),
    sdk!(
        "firebase_remote_config",
        "Firebase Remote Config",
        OssEcosystem::MavenGradle,
        "core",
        "com.google.firebase:firebase-config:21.6.3",
        &["com.google.firebase.remoteconfig."]
    ),
    sdk!(
        "firebase_core",
        "Firebase Core SDK",
        OssEcosystem::MavenGradle,
        "analytics",
        "com.google.firebase:firebase-common:20.4.2",
        &["com.google.firebase."]
    ),
    sdk!(
        "google_play_services",
        "Google Play Services",
        OssEcosystem::MavenGradle,
        "core",
        "com.google.android.gms:play-services-base:18.3.0",
        &["com.google.android.gms.", "com.google.android.play."]
    ),
    sdk!(
        "applovin",
        "AppLovin MAX SDK",
        OssEcosystem::MavenGradle,
        "ads",
        "com.applovin:applovin-sdk:12.1.0",
        &["com.applovin."]
    ),
    sdk!(
        "ironsource",
        "Unity LevelPlay / ironSource SDK",
        OssEcosystem::MavenGradle,
        "ads",
        "com.ironsource.sdk:mediationsdk:7.9.0",
        &["com.ironsource.", "com.unity3d.mediation."]
    ),
    sdk!(
        "unity_ads",
        "Unity Ads SDK",
        OssEcosystem::MavenGradle,
        "ads",
        "com.unity3d.ads:unity-ads:4.9.3",
        &["com.unity3d.ads.", "com.unity3d.services."]
    ),
    sdk!(
        "vungle",
        "Liftoff / Vungle Ads SDK",
        OssEcosystem::MavenGradle,
        "ads",
        "com.vungle:vungle-ads:7.3.1",
        &["com.vungle."]
    ),
    sdk!(
        "chartboost",
        "Chartboost Ads SDK",
        OssEcosystem::MavenGradle,
        "ads",
        "com.chartboost:chartboost-sdk:9.7.0",
        &["com.chartboost."]
    ),
    sdk!(
        "inmobi",
        "InMobi Ads SDK",
        OssEcosystem::MavenGradle,
        "ads",
        "com.inmobi.monetization:inmobi-ads:10.6.7",
        &["com.inmobi."]
    ),
    sdk!(
        "mintegral",
        "Mintegral Ads SDK",
        OssEcosystem::MavenGradle,
        "ads",
        "com.mbridge.msdk.oversea:mbbanner:16.6.51",
        &["com.mbridge."]
    ),
    sdk!(
        "pangle_bytedance",
        "Pangle / ByteDance Ads SDK",
        OssEcosystem::MavenGradle,
        "ads",
        "com.pangle.global:ads-sdk:5.8.0.7",
        &["com.bytedance.sdk."]
    ),
    sdk!(
        "facebook_ads",
        "Meta Audience Network Ads",
        OssEcosystem::MavenGradle,
        "ads",
        "com.facebook.android:audience-network-sdk:6.17.0",
        &["com.facebook.ads."]
    ),
    sdk!(
        "facebook_sdk",
        "Meta Facebook Android SDK",
        OssEcosystem::MavenGradle,
        "analytics",
        "com.facebook.android:facebook-android-sdk:17.0.0",
        &["com.facebook."]
    ),
    sdk!(
        "appsflyer",
        "AppsFlyer Attribution SDK",
        OssEcosystem::MavenGradle,
        "analytics",
        "com.appsflyer:af-android-sdk:6.13.1",
        &["com.appsflyer."]
    ),
    sdk!(
        "adjust",
        "Adjust Attribution SDK",
        OssEcosystem::MavenGradle,
        "analytics",
        "com.adjust.sdk:adjust-android:4.38.0",
        &["com.adjust.sdk."]
    ),
    sdk!(
        "singular",
        "Singular Attribution SDK",
        OssEcosystem::MavenGradle,
        "analytics",
        "com.singular.sdk:singular_sdk:12.4.0",
        &["com.singular.sdk."]
    ),
    sdk!(
        "branch_io",
        "Branch Deep Linking SDK",
        OssEcosystem::MavenGradle,
        "analytics",
        "io.branch.sdk.android:library:5.9.0",
        &["io.branch."]
    ),
    sdk!(
        "onesignal",
        "OneSignal Push SDK",
        OssEcosystem::MavenGradle,
        "analytics",
        "com.onesignal:OneSignal:5.1.6",
        &["com.onesignal."]
    ),
    sdk!(
        "sentry_android",
        "Sentry Error Tracking",
        OssEcosystem::MavenGradle,
        "analytics",
        "io.sentry:sentry-android:7.6.0",
        &["io.sentry."]
    ),
    sdk!(
        "bugly",
        "Tencent Bugly SDK",
        OssEcosystem::MavenGradle,
        "analytics",
        "com.tencent.bugly:crashreport:4.1.9.3",
        &["com.tencent.bugly."]
    ),
    sdk!(
        "umeng",
        "Umeng Analytics SDK",
        OssEcosystem::MavenGradle,
        "analytics",
        "com.umeng.umsdk:common:9.6.8",
        &["com.umeng."]
    ),
    sdk!(
        "opencv_android",
        "OpenCV for Android",
        OssEcosystem::MavenGradle,
        "vision",
        "org.opencv:opencv:4.9.0",
        &["org.opencv."]
    ),
    sdk!(
        "mlkit_vision",
        "Google ML Kit Vision",
        OssEcosystem::MavenGradle,
        "vision",
        "com.google.mlkit:vision-common:17.3.0",
        &["com.google.mlkit."]
    ),
    sdk!(
        "zxing",
        "ZXing Barcode Library",
        OssEcosystem::MavenGradle,
        "vision",
        "com.google.zxing:core:3.5.3",
        &["com.google.zxing."]
    ),
    sdk!(
        "ffmpeg_kit",
        "FFmpegKit Android",
        OssEcosystem::MavenGradle,
        "media",
        "com.arthenica:ffmpeg-kit-full:6.0-2",
        &["com.arthenica.ffmpegkit.", "com.arthenica.mobileffmpeg."]
    ),
    sdk!(
        "webrtc_android",
        "WebRTC Android SDK",
        OssEcosystem::MavenGradle,
        "media",
        "io.github.webrtc-sdk:android:114.5735.10",
        &["org.webrtc."]
    ),
    sdk!(
        "exoplayer_media3",
        "AndroidX Media3 / ExoPlayer",
        OssEcosystem::MavenGradle,
        "media",
        "androidx.media3:media3-exoplayer:1.3.0",
        &["androidx.media3.", "com.google.android.exoplayer2."]
    ),
    sdk!(
        "lottie_android",
        "Airbnb Lottie Animations",
        OssEcosystem::MavenGradle,
        "ui",
        "com.airbnb.android:lottie:6.4.0",
        &["com.airbnb.lottie."]
    ),
    sdk!(
        "coil",
        "Coil Kotlin Image Loader",
        OssEcosystem::MavenGradle,
        "ui",
        "io.coil-kt:coil:2.6.0",
        &["coil."]
    ),
    sdk!(
        "picasso",
        "Square Picasso",
        OssEcosystem::MavenGradle,
        "ui",
        "com.squareup.picasso:picasso:2.8",
        &["com.squareup.picasso."]
    ),
    sdk!(
        "glide",
        "Glide Image Loader",
        OssEcosystem::MavenGradle,
        "ui",
        "com.github.bumptech.glide:glide:4.16.0",
        &["com.bumptech.glide."]
    ),
    sdk!(
        "billing_client",
        "Google Play Billing Library",
        OssEcosystem::MavenGradle,
        "core",
        "com.android.billingclient:billing-ktx:6.2.0",
        &["com.android.billingclient."]
    ),
    sdk!("androidx_appcompat", "AndroidX AppCompat", OssEcosystem::MavenGradle, "ui", "androidx.appcompat:appcompat:1.6.1", &["androidx.appcompat."], ver: &["appcompat"], crypto: false),
    sdk!(
        "androidx_core",
        "AndroidX Core / KTX",
        OssEcosystem::MavenGradle,
        "core",
        "androidx.core:core-ktx:1.12.0",
        &[
            "androidx.core.",
            "androidx.annotation.",
            "androidx.collection."
        ]
    ),
    sdk!(
        "androidx_fragment",
        "AndroidX Fragment",
        OssEcosystem::MavenGradle,
        "ui",
        "androidx.fragment:fragment-ktx:1.6.2",
        &["androidx.fragment.", "androidx.activity."]
    ),
    sdk!(
        "androidx_lifecycle",
        "AndroidX Lifecycle",
        OssEcosystem::MavenGradle,
        "core",
        "androidx.lifecycle:lifecycle-runtime-ktx:2.7.0",
        &["androidx.lifecycle.", "androidx.arch."]
    ),
    sdk!(
        "androidx_room",
        "AndroidX Room Persistence",
        OssEcosystem::MavenGradle,
        "core",
        "androidx.room:room-runtime:2.6.1",
        &["androidx.room.", "androidx.sqlite."]
    ),
    sdk!(
        "androidx_work",
        "AndroidX WorkManager",
        OssEcosystem::MavenGradle,
        "core",
        "androidx.work:work-runtime-ktx:2.9.0",
        &["androidx.work."]
    ),
    sdk!(
        "androidx_ui_widgets",
        "AndroidX UI Widgets",
        OssEcosystem::MavenGradle,
        "ui",
        "androidx.recyclerview:recyclerview:1.3.2",
        &[
            "androidx.recyclerview.",
            "androidx.constraintlayout.",
            "androidx.vectordrawable.",
            "androidx.viewpager"
        ]
    ),
    sdk!(
        "material_components",
        "Material Components for Android",
        OssEcosystem::MavenGradle,
        "ui",
        "com.google.android.material:material:1.11.0",
        &["com.google.android.material."]
    ),
    sdk!(
        "kotlin_stdlib_coroutines",
        "Kotlin Stdlib & Coroutines",
        OssEcosystem::MavenGradle,
        "core",
        "org.jetbrains.kotlinx:kotlinx-coroutines-android:1.7.3",
        &["kotlin.", "kotlinx."]
    ),
    sdk!("okhttp3", "Square OkHttp", OssEcosystem::MavenGradle, "network", "com.squareup.okhttp3:okhttp:4.12.0", &["okhttp3.", "okio."], ver: &["okhttp/"], crypto: false),
    sdk!(
        "retrofit2",
        "Square Retrofit",
        OssEcosystem::MavenGradle,
        "network",
        "com.squareup.retrofit2:retrofit:2.9.0",
        &["retrofit2."]
    ),
    sdk!(
        "grpc_java",
        "gRPC Java",
        OssEcosystem::MavenGradle,
        "network",
        "io.grpc:grpc-okhttp:1.62.2",
        &["io.grpc."]
    ),
    sdk!(
        "gson",
        "Google Gson",
        OssEcosystem::MavenGradle,
        "core",
        "com.google.code.gson:gson:2.10.1",
        &["com.google.gson."]
    ),
    sdk!(
        "jackson",
        "FasterXML Jackson",
        OssEcosystem::MavenGradle,
        "core",
        "com.fasterxml.jackson.core:jackson-databind:2.16.1",
        &["com.fasterxml.jackson."]
    ),
    sdk!(
        "fastjson",
        "Alibaba Fastjson",
        OssEcosystem::MavenGradle,
        "core",
        "com.alibaba:fastjson:1.2.83",
        &["com.alibaba.fastjson."]
    ),
    sdk!(
        "protobuf_java",
        "Google Protobuf Java",
        OssEcosystem::MavenGradle,
        "core",
        "com.google.protobuf:protobuf-javalite:3.25.3",
        &["com.google.protobuf."]
    ),
    sdk!(
        "rxjava",
        "ReactiveX RxJava",
        OssEcosystem::MavenGradle,
        "core",
        "io.reactivex.rxjava3:rxjava:3.1.8",
        &["io.reactivex."]
    ),
    sdk!(
        "dagger_hilt",
        "Dagger / Hilt DI",
        OssEcosystem::MavenGradle,
        "core",
        "com.google.dagger:hilt-android:2.51",
        &["dagger."]
    ),
    sdk!("bouncycastle", "BouncyCastle Crypto Provider", OssEcosystem::MavenGradle, "crypto", "org.bouncycastle:bcprov-jdk18on:1.77", &["org.bouncycastle."], ver: &["BouncyCastle"], crypto: true),
    sdk!("conscrypt", "Conscrypt Android TLS", OssEcosystem::MavenGradle, "crypto", "org.conscrypt:conscrypt-android:2.5.2", &["org.conscrypt."], ver: &[], crypto: true),
    // --- .NET / Unity (NuGet) ---
    sdk!("dotnet_bcl", ".NET Base Class Library", OssEcosystem::NuGet, "core", "NETStandard.Library:2.0.3", &["System.", "Microsoft.", "mscorlib"], ver: &[], crypto: true),
    sdk!("unity_engine", "Unity Engine Runtime Modules", OssEcosystem::NuGet, "engine", "UnityEngine.CoreModule:2022.3.0", &["UnityEngine.", "UnityEditor.", "Unity.", "TMPro."], ver: &["2021.", "2022.", "2023.", "6000."], crypto: false),
    sdk!("newtonsoft_json", "Newtonsoft.Json", OssEcosystem::NuGet, "core", "Newtonsoft.Json:13.0.3", &["Newtonsoft.Json."], ver: &["13.0.", "12.0."], crypto: false),
    sdk!("realtaiizor_ui", "ReaLTaiizor WinForms UI", OssEcosystem::NuGet, "ui", "ReaLTaiizor:3.8.0.0", &["ReaLTaiizor."], ver: &["3.8.", "3.7."], crypto: false),
    sdk!(
        "google_protobuf_net",
        "Google.Protobuf (.NET)",
        OssEcosystem::NuGet,
        "core",
        "Google.Protobuf:3.25.1",
        &["Google.Protobuf."]
    ),
    sdk!(
        "unitask",
        "Cysharp UniTask",
        OssEcosystem::NuGet,
        "core",
        "UniTask:2.5.0",
        &["Cysharp.Threading.Tasks."]
    ),
    sdk!(
        "dotween",
        "Demigiant DOTween",
        OssEcosystem::NuGet,
        "ui",
        "DOTween:1.2.745",
        &["DG.Tweening."]
    ),
    sdk!(
        "playfab",
        "Microsoft PlayFab Unity SDK",
        OssEcosystem::NuGet,
        "analytics",
        "PlayFabAllSDK:2.182.240",
        &["PlayFab."]
    ),
    sdk!(
        "photon_pun",
        "Photon PUN2 / Fusion Networking",
        OssEcosystem::NuGet,
        "network",
        "Photon.UnityNetworking:2.45.0",
        &["Photon."]
    ),
    sdk!(
        "firebase_unity",
        "Firebase Unity SDK",
        OssEcosystem::NuGet,
        "analytics",
        "Firebase.Analytics:11.8.0",
        &["Firebase."]
    ),
    sdk!(
        "admob_unity",
        "Google Mobile Ads Unity Plugin",
        OssEcosystem::NuGet,
        "ads",
        "GoogleMobileAds.Unity:8.7.0",
        &["GoogleMobileAds."]
    ),
    sdk!(
        "unity_addressables",
        "Unity Addressables & Scriptable",
        OssEcosystem::NuGet,
        "engine",
        "Unity.Addressables:1.21.19",
        &[
            "UnityEngine.AddressableAssets.",
            "UnityEngine.ResourceManagement."
        ]
    ),
    sdk!(
        "cinemachine",
        "Unity Cinemachine",
        OssEcosystem::NuGet,
        "engine",
        "Unity.Cinemachine:2.9.7",
        &["Cinemachine."]
    ),
    sdk!(
        "zenject",
        "Extenject / Zenject DI",
        OssEcosystem::NuGet,
        "core",
        "Extenject:9.2.0",
        &["Zenject."]
    ),
    sdk!(
        "litjson",
        "LitJson (.NET)",
        OssEcosystem::NuGet,
        "core",
        "LitJson:0.19.0",
        &["LitJson."]
    ),
    sdk!(
        "messagepack_csharp",
        "MessagePack for C#",
        OssEcosystem::NuGet,
        "core",
        "MessagePack:2.5.140",
        &["MessagePack."]
    ),
    sdk!(
        "sqlite_net",
        "SQLite-net",
        OssEcosystem::NuGet,
        "core",
        "sqlite-net-pcl:1.9.172",
        &["SQLite."]
    ),
    sdk!(
        "opencv_sharp",
        "OpenCvSharp / OpenCV for Unity",
        OssEcosystem::NuGet,
        "vision",
        "OpenCvSharp4:4.9.0",
        &["OpenCvSharp.", "OpenCVForUnity."]
    ),
    sdk!(
        "iron_python",
        "NLua / MoonSharp Scripting",
        OssEcosystem::NuGet,
        "engine",
        "MoonSharp:2.0.0",
        &["MoonSharp.", "NLua."]
    ),
    // --- Native C/C++ (CMake) ---
    sdk!("opencv_native", "OpenCV C++ Native", OssEcosystem::CMakeNative, "vision", "OpenCV::OpenCV (4.9.0)", &["cv::", "Java_org_opencv_", "cvCreate", "cvCvtColor"], stems: &["opencv_java", "opencv_world", "opencv"]),
    sdk!("ffmpeg_native", "FFmpeg Native (libavcodec/libavformat)", OssEcosystem::CMakeNative, "media", "FFmpeg::avcodec (6.1)", &["avcodec_", "avformat_", "avutil_", "sws_scale", "av_frame_"], stems: &["avcodec", "avformat", "avutil", "swscale", "ffmpeg"]),
    sdk!("webrtc_native", "WebRTC Native Engine", OssEcosystem::CMakeNative, "media", "WebRTC::webrtc (M120)", &["webrtc::", "cricket::", "Java_org_webrtc_"], stems: &["jingle_peerconnection", "webrtc"]),
    sdk!("fmod_audio", "FMOD Studio Audio Engine", OssEcosystem::CMakeNative, "media", "FMOD::fmod (2.02)", &["FMOD_System_", "FMOD::Studio", "FMOD_Channel"], stems: &["fmodstudio", "fmodl", "fmod"]),
    sdk!("wwise_audio", "Audiokinetic Wwise Engine", OssEcosystem::CMakeNative, "media", "Wwise::AkSoundEngine (2023.1)", &["AK::SoundEngine", "AK::MemoryMgr"], stems: &["ak_soundengine", "libak"]),
    sdk!("live2d_cubism", "Live2D Cubism Core", OssEcosystem::CMakeNative, "engine", "Live2D::CubismCore (4.2)", &["csmGetVersion", "csmInitializeModel", "Live2D::"], stems: &["live2dcubismcore"]),
    sdk!("spine_cpp", "Esoteric Spine Runtime", OssEcosystem::CMakeNative, "engine", "Spine::spine-cpp (4.1)", &["spine::Skeleton", "spSkeleton_", "spine::AnimationState"], stems: &["spine"]),
    sdk!("zlib", "zlib Compression", OssEcosystem::CMakeNative, "core", "ZLIB::ZLIB (1.3)", &["inflateInit", "deflateInit", "adler32", "crc32"], ver: &["inflate 1.", "deflate 1."], crypto: false),
    sdk!("openssl_boringssl", "OpenSSL / BoringSSL", OssEcosystem::CMakeNative, "crypto", "OpenSSL::Crypto (3.2)", &["EVP_", "SSL_CTX_", "CRYPTO_", "OPENSSL_", "bssl::"], ver: &["OpenSSL ", "BoringSSL"], crypto: true),
    sdk!("liboqs_pqc", "Open Quantum Safe (liboqs PQC)", OssEcosystem::CMakeNative, "crypto", "OQS::oqs (0.10)", &["OQS_KEM_", "OQS_SIG_", "OQS_KEM_ml_kem", "OQS_SIG_ml_dsa"], stems: &["oqs"]),
    sdk!("mbedtls", "Mbed TLS", OssEcosystem::CMakeNative, "crypto", "MbedTLS::mbedcrypto (3.6)", &["mbedtls_aes_", "mbedtls_pk_", "mbedtls_ssl_", "mbedtls_sha256_"], stems: &["mbedtls", "mbedcrypto"]),
    sdk!("libsodium", "libsodium Crypto", OssEcosystem::CMakeNative, "crypto", "unofficial-sodium::sodium (1.0.19)", &["crypto_sign_ed25519", "crypto_box_", "sodium_init", "crypto_aead_"], stems: &["sodium"]),
    sdk!("wolfssl", "wolfSSL Embedded TLS", OssEcosystem::CMakeNative, "crypto", "wolfssl::wolfssl (5.7)", &["wolfSSL_", "wc_Aes", "wc_MlKem", "wc_Dilithium"], stems: &["wolfssl"]),
    sdk!("libcurl", "libcurl", OssEcosystem::CMakeNative, "network", "CURL::libcurl (8.5)", &["curl_easy_", "curl_multi_", "curl_global_"], ver: &["libcurl/"], crypto: false),
    sdk!(
        "grpc_cpp",
        "gRPC C++",
        OssEcosystem::CMakeNative,
        "network",
        "gRPC::grpc++ (1.62)",
        &["grpc::ServerBuilder", "grpc::CreateChannel", "grpc_impl::"]
    ),
    sdk!("sqlite3", "SQLite 3", OssEcosystem::CMakeNative, "core", "SQLite::SQLite3 (3.45)", &["sqlite3_open", "sqlite3_prepare", "sqlite3_step", "sqlite3_exec"], ver: &["SQLite format 3", "3.4"], crypto: false),
    sdk!("libpng", "libpng", OssEcosystem::CMakeNative, "media", "PNG::PNG (1.6)", &["png_create_read_struct", "png_read_info", "png_set_"], ver: &["libpng version "], crypto: false),
    sdk!("libjpeg_turbo", "libjpeg-turbo", OssEcosystem::CMakeNative, "media", "JPEG::JPEG (3.0)", &["jpeg_CreateDecompress", "jpeg_read_header", "tjInitDecompress"], stems: &["turbojpeg", "jpeg"]),
    sdk!("libwebp", "libwebp Image Codec", OssEcosystem::CMakeNative, "media", "WebP::webp (1.4)", &["WebPDecode", "WebPEncode", "VP8LDecode"], stems: &["webp"]),
    sdk!(
        "protobuf_cpp",
        "Google Protobuf C++",
        OssEcosystem::CMakeNative,
        "core",
        "protobuf::libprotobuf (3.25)",
        &["google::protobuf::"]
    ),
    sdk!(
        "flatbuffers",
        "Google FlatBuffers",
        OssEcosystem::CMakeNative,
        "core",
        "flatbuffers::flatbuffers (24.3)",
        &["flatbuffers::FlatBufferBuilder", "flatbuffers::Table"]
    ),
    sdk!(
        "rapidjson",
        "Tencent RapidJSON",
        OssEcosystem::CMakeNative,
        "core",
        "RapidJSON::RapidJSON (1.1)",
        &["rapidjson::GenericValue", "rapidjson::GenericDocument"]
    ),
    sdk!(
        "nlohmann_json",
        "nlohmann/json C++",
        OssEcosystem::CMakeNative,
        "core",
        "nlohmann_json::nlohmann_json (3.11)",
        &["nlohmann::json", "nlohmann::detail"]
    ),
    sdk!(
        "abseil_cpp",
        "Google Abseil C++",
        OssEcosystem::CMakeNative,
        "core",
        "absl::base (20240116)",
        &[
            "absl::lts_",
            "absl::base_internal",
            "absl::strings_internal"
        ]
    ),
    sdk!(
        "fmtlib",
        "fmt C++ Formatting Library",
        OssEcosystem::CMakeNative,
        "core",
        "fmt::fmt (10.2)",
        &["fmt::v", "fmt::detail::"]
    ),
    sdk!("cocos2d", "Cocos2d-x / Axmol Game Engine", OssEcosystem::CMakeNative, "engine", "cocos2d::cocos2d (4.0)", &["cocos2d::", "ax::"], ver: &["cocos2d-x "], crypto: false),
    sdk!("lua_runtime", "Lua / LuaJIT VM", OssEcosystem::CMakeNative, "engine", "Lua::Lua (5.4)", &["luaL_newstate", "lua_pcall", "lua_getglobal", "luaopen_"], ver: &["$LuaVersion:", "LuaJIT "], crypto: false),
    sdk!("v8_js", "Google V8 JavaScript Engine", OssEcosystem::CMakeNative, "engine", "V8::v8 (12.4)", &["v8::Isolate", "v8::Context", "v8::internal::"], stems: &["libv8", "v8"]),
    sdk!("hermes_vm", "Meta Hermes JS Engine", OssEcosystem::CMakeNative, "engine", "Hermes::hermes (0.74)", &["facebook::hermes::", "hermes::vm::"], stems: &["libhermes"]),
    sdk!("bytehook", "ByteDance ByteHook (bhook)", OssEcosystem::CMakeNative, "core", "bhook::bytehook (1.0.9)", &["bytehook_", "bh_hook_", "bh_trampo_"], ver: &["bytehook version "], crypto: false),
    sdk!("shadowhook", "ByteDance ShadowHook", OssEcosystem::CMakeNative, "core", "shadowhook::shadowhook (1.0.9)", &["shadowhook_hook_", "shadowhook_init"], stems: &["shadowhook"]),
    sdk!("crashpad_breakpad", "Google Breakpad / Crashpad", OssEcosystem::CMakeNative, "analytics", "Crashpad::crashpad (1.0)", &["google_breakpad::", "crashpad::"], stems: &["breakpad", "crashpad"]),
    sdk!(
        "zstd",
        "Zstandard (zstd)",
        OssEcosystem::CMakeNative,
        "core",
        "zstd::libzstd (1.5)",
        &["ZSTD_decompress", "ZSTD_compress", "ZSTD_createDCtx"]
    ),
    sdk!(
        "lz4",
        "LZ4 Compression",
        OssEcosystem::CMakeNative,
        "core",
        "LZ4::lz4 (1.9.4)",
        &["LZ4_decompress_", "LZ4_compress_"]
    ),
    sdk!(
        "brotli",
        "Brotli Compression",
        OssEcosystem::CMakeNative,
        "core",
        "Brotli::brotlidec (1.1)",
        &["BrotliDecoderDecompress", "BrotliEncoderCompress"]
    ),
    sdk!(
        "crt_libcxx",
        "C++ Standard Library / MSVC CRT",
        OssEcosystem::CMakeNative,
        "core",
        "Toolchain::StdCpp",
        &[
            "std::__1::",
            "std::__ndk1::",
            "std::__cxx11::",
            "__security_check_cookie",
            "__scrt_"
        ]
    ),
    // --- Apple iOS / macOS (SwiftPM / CocoaPods) ---
    sdk!("admob_ios", "Google Mobile Ads (AdMob iOS)", OssEcosystem::SwiftPmCocoaPods, "ads", "Google-Mobile-Ads-SDK:11.2.0", &["GoogleMobileAds", "GADMobileAds", "GADBannerView", "GADInterstitialAd"], stems: &["GoogleMobileAds"]),
    sdk!("firebase_ios_analytics", "Firebase Analytics (iOS)", OssEcosystem::SwiftPmCocoaPods, "analytics", "FirebaseAnalytics:10.24.0", &["FirebaseAnalytics", "FIRAnalytics"], stems: &["FirebaseAnalytics"]),
    sdk!("firebase_ios_crashlytics", "Firebase Crashlytics (iOS)", OssEcosystem::SwiftPmCocoaPods, "analytics", "FirebaseCrashlytics:10.24.0", &["FirebaseCrashlytics", "FIRCrashlytics"], stems: &["FirebaseCrashlytics"]),
    sdk!("firebase_ios_messaging", "Firebase Messaging (iOS)", OssEcosystem::SwiftPmCocoaPods, "analytics", "FirebaseMessaging:10.24.0", &["FirebaseMessaging", "FIRMessaging"], stems: &["FirebaseMessaging"]),
    sdk!("applovin_ios", "AppLovin SDK (iOS)", OssEcosystem::SwiftPmCocoaPods, "ads", "AppLovinSDK:12.4.1", &["AppLovinSDK", "ALSdk", "MAAdView"], stems: &["AppLovinSDK"]),
    sdk!("ironsource_ios", "ironSource SDK (iOS)", OssEcosystem::SwiftPmCocoaPods, "ads", "IronSourceSDK:7.9.0", &["IronSource", "ISBannerView"], stems: &["IronSource"]),
    sdk!("appsflyer_ios", "AppsFlyer Framework (iOS)", OssEcosystem::SwiftPmCocoaPods, "analytics", "AppsFlyerFramework:6.14.2", &["AppsFlyerLib"], stems: &["AppsFlyerLib"]),
    sdk!("adjust_ios", "Adjust SDK (iOS)", OssEcosystem::SwiftPmCocoaPods, "analytics", "Adjust:4.38.0", &["AdjustSdk", "ADJAdjust"], stems: &["AdjustSdk"]),
    sdk!("facebook_ios", "Facebook SDK (iOS)", OssEcosystem::SwiftPmCocoaPods, "analytics", "FBSDKCoreKit:17.0.0", &["FBSDKCoreKit", "FBSDKLoginKit", "FBAudienceNetwork"], stems: &["FBSDKCoreKit"]),
    sdk!("alamofire", "Alamofire Networking (Swift)", OssEcosystem::SwiftPmCocoaPods, "network", "https://github.com/Alamofire/Alamofire.git:5.9.1", &["Alamofire."], stems: &["Alamofire"]),
    sdk!("sdwebimage", "SDWebImage (iOS)", OssEcosystem::SwiftPmCocoaPods, "ui", "SDWebImage:5.19.1", &["SDWebImage", "UIImageView+WebCache"], stems: &["SDWebImage"]),
    sdk!("kingfisher", "Kingfisher Image Loader (Swift)", OssEcosystem::SwiftPmCocoaPods, "ui", "https://github.com/onevcat/Kingfisher.git:7.11.0", &["Kingfisher."], stems: &["Kingfisher"]),
    sdk!("snapkit", "SnapKit AutoLayout DSL (Swift)", OssEcosystem::SwiftPmCocoaPods, "ui", "https://github.com/SnapKit/SnapKit.git:5.7.1", &["SnapKit."], stems: &["SnapKit"]),
    sdk!("moya", "Moya Network Abstraction", OssEcosystem::SwiftPmCocoaPods, "network", "https://github.com/Moya/Moya.git:15.0.3", &["Moya."], stems: &["Moya"]),
    sdk!("lottie_ios", "Lottie iOS", OssEcosystem::SwiftPmCocoaPods, "ui", "lottie-ios:4.4.1", &["Lottie.", "LottieAnimationView"], stems: &["Lottie"]),
    sdk!("realm_ios", "Realm Swift Database", OssEcosystem::SwiftPmCocoaPods, "core", "RealmSwift:10.49.1", &["RealmSwift.", "RLMObject"], stems: &["RealmSwift"]),
    sdk!("opencv_ios", "OpenCV2 Framework (iOS)", OssEcosystem::SwiftPmCocoaPods, "vision", "OpenCV:4.9.0", &["opencv2", "CvVideoCamera"], stems: &["opencv2"]),
    sdk!("webrtc_ios", "WebRTC Framework (iOS)", OssEcosystem::SwiftPmCocoaPods, "media", "GoogleWebRTC:1.1.31999", &["RTCVideoTrack", "RTCPeerConnection"], stems: &["WebRTC"]),
    sdk!("sentry_ios", "Sentry Cocoa SDK (iOS)", OssEcosystem::SwiftPmCocoaPods, "analytics", "Sentry:8.24.0", &["Sentry.", "SentrySDK"], stems: &["Sentry"]),
    sdk!("flutter_ios", "Flutter iOS Engine", OssEcosystem::SwiftPmCocoaPods, "engine", "Flutter:3.19.0", &["FlutterEngine", "FlutterViewController", "FlutterPlugin"], stems: &["Flutter"]),
    sdk!("unity_ios_framework", "UnityFramework iOS Runtime", OssEcosystem::SwiftPmCocoaPods, "engine", "UnityFramework:2022.3.0", &["UnityFramework", "UnityAppController"], stems: &["UnityFramework"]),
    sdk!("swift_nio", "Apple SwiftNIO", OssEcosystem::SwiftPmCocoaPods, "network", "https://github.com/apple/swift-nio.git:2.64.0", &["NIO.", "NIOCore.", "NIOPosix."], stems: &["NIOCore"]),
    // --- Dart / Flutter (Pub) ---
    sdk!(
        "dart_sdk",
        "Dart Core SDK",
        OssEcosystem::DartPub,
        "core",
        "sdk: dart",
        &["dart:"]
    ),
    sdk!(
        "flutter_framework",
        "Flutter Framework",
        OssEcosystem::DartPub,
        "engine",
        "flutter: sdk: flutter",
        &["package:flutter/"]
    ),
    sdk!(
        "dart_dio",
        "Dio HTTP Client",
        OssEcosystem::DartPub,
        "network",
        "dio: ^5.4.0",
        &["package:dio/"]
    ),
    sdk!(
        "dart_provider",
        "Flutter Provider",
        OssEcosystem::DartPub,
        "ui",
        "provider: ^6.1.0",
        &["package:provider/"]
    ),
    sdk!(
        "dart_shared_preferences",
        "SharedPreferences Plugin",
        OssEcosystem::DartPub,
        "core",
        "shared_preferences: ^2.2.2",
        &["package:shared_preferences/"]
    ),
    sdk!(
        "dart_http",
        "Dart HTTP Package",
        OssEcosystem::DartPub,
        "network",
        "http: ^1.2.0",
        &["package:http/"]
    ),
    sdk!(
        "firebase_core_dart",
        "FlutterFire Firebase",
        OssEcosystem::DartPub,
        "analytics",
        "firebase_core: ^2.27.0",
        &[
            "package:firebase_core/",
            "package:firebase_analytics/",
            "package:firebase_crashlytics/"
        ]
    ),
    sdk!(
        "google_mobile_ads_dart",
        "Flutter Google Mobile Ads",
        OssEcosystem::DartPub,
        "ads",
        "google_mobile_ads: ^5.0.0",
        &["package:google_mobile_ads/"]
    ),
    sdk!(
        "riverpod",
        "Flutter Riverpod",
        OssEcosystem::DartPub,
        "ui",
        "flutter_riverpod: ^2.5.1",
        &["package:flutter_riverpod/", "package:riverpod/"]
    ),
    sdk!(
        "bloc",
        "Flutter BLoC",
        OssEcosystem::DartPub,
        "ui",
        "flutter_bloc: ^8.1.5",
        &["package:flutter_bloc/", "package:bloc/"]
    ),
    sdk!(
        "getx",
        "Flutter GetX",
        OssEcosystem::DartPub,
        "ui",
        "get: ^4.6.6",
        &["package:get/"]
    ),
    sdk!(
        "hive",
        "Hive NoSQL Box",
        OssEcosystem::DartPub,
        "core",
        "hive: ^2.2.3",
        &["package:hive/", "package:hive_flutter/"]
    ),
    sdk!(
        "sqflite",
        "Sqflite SQLite Plugin",
        OssEcosystem::DartPub,
        "core",
        "sqflite: ^2.3.2",
        &["package:sqflite/"]
    ),
    sdk!(
        "webview_flutter",
        "Flutter WebView Plugin",
        OssEcosystem::DartPub,
        "ui",
        "webview_flutter: ^4.7.0",
        &["package:webview_flutter/"]
    ),
];

pub fn normalize_class_dotted(raw: &str) -> String {
    let trimmed = raw.trim().trim_start_matches('L').trim_end_matches(';');
    trimmed.replace('/', ".")
}

fn cache_has_lib(oss_cache: Option<&Path>, lib_id: &str) -> bool {
    let Some(root) = oss_cache else {
        return false;
    };
    root.join(lib_id).is_dir()
}

fn collect_cache_identifiers(oss_cache: &Path, lib_id: &str) -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    let dir = oss_cache.join(lib_id);
    if !dir.is_dir() {
        return ids;
    }
    let mut stack = vec![dir];
    let mut total_bytes = 0usize;
    let mut files_seen = 0usize;
    while let Some(cur) = stack.pop() {
        let Ok(rd) = fs::read_dir(&cur) else {
            continue;
        };
        for ent in rd.flatten() {
            let path = ent.path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            if files_seen >= 128 || total_bytes >= MAX_CACHE_SCAN_BYTES {
                return ids;
            }
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if !matches!(
                ext.as_str(),
                "h" | "hpp" | "c" | "cpp" | "cc" | "java" | "kt" | "cs" | "dart" | "swift" | "m"
            ) {
                continue;
            }
            if let Ok(text) = fs::read_to_string(&path) {
                files_seen += 1;
                total_bytes += text.len();
                for token in text.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
                    if token.len() >= 3 {
                        ids.insert(token.to_owned());
                    }
                }
            }
        }
    }
    ids
}

fn bare_method_or_symbol(s: &str) -> &str {
    let after_colon = s.rsplit("::").next().unwrap_or(s);
    let after_dot = after_colon.rsplit('.').next().unwrap_or(after_colon);
    after_dot.split('(').next().unwrap_or(after_dot)
}

fn probe_version_after(haystacks: &[String], marker: &str) -> Option<String> {
    for h in haystacks {
        if let Some(pos) = h.find(marker) {
            let tail = &h[pos + marker.len()..];
            let ver: String = tail
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
                .take(24)
                .collect();
            let clean = ver
                .trim_matches(|c| matches!(c, '.' | '-' | '_'))
                .to_owned();
            if clean.chars().any(|c| c.is_ascii_digit()) {
                return Some(clean);
            }
        }
    }
    None
}

fn choose_strategy(
    lib_id: &str,
    policy: OssPolicy,
    oss_cache: Option<&Path>,
) -> OssResolutionStrategy {
    match policy {
        OssPolicy::Decompile => OssResolutionStrategy::AstDecompiled,
        OssPolicy::Stub => OssResolutionStrategy::ApiStubEmitted {
            stub_file: format!("third_party/stubs/{lib_id}_stub"),
        },
        OssPolicy::Graft | OssPolicy::Auto if cache_has_lib(oss_cache, lib_id) => {
            OssResolutionStrategy::SourceGrafted {
                grafted_files: 0,
                modified_items: 0,
            }
        }
        OssPolicy::Auto | OssPolicy::Replace | OssPolicy::Graft => {
            OssResolutionStrategy::PackageReplaced
        }
    }
}

pub fn load_custom_catalog(path: &Path) -> Result<Vec<CustomCatalogEntry>> {
    let txt = fs::read_to_string(path)
        .with_context(|| format!("reading custom OSS catalog {}", path.display()))?;
    let list: Vec<CustomCatalogEntry> = serde_json::from_str(&txt)
        .with_context(|| format!("parsing custom OSS catalog JSON {}", path.display()))?;
    Ok(list)
}

pub fn probe_archive_oss_versions(archive_or_dir: &Path) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut record_meta = |name: &str, content: &str| {
        let lower = name.to_ascii_lowercase();
        if lower.ends_with(".version")
            && lower.contains("meta-inf/")
            && let Some(fname) = Path::new(name).file_stem().and_then(|s| s.to_str())
        {
            let ver = content.lines().next().unwrap_or("").trim();
            if ver.chars().any(|c| c.is_ascii_digit()) && ver.len() <= 32 {
                let ga_dash = fname.replace('_', ":");
                out.insert(ga_dash.clone(), ver.to_owned());
                out.insert(fname.to_owned(), ver.to_owned());
            }
        } else if lower.ends_with("pom.properties") && lower.contains("meta-inf/maven/") {
            let mut ver = None;
            let mut gid = None;
            let mut aid = None;
            for line in content.lines() {
                if let Some(v) = line.strip_prefix("version=") {
                    ver = Some(v.trim().to_owned());
                } else if let Some(g) = line.strip_prefix("groupId=") {
                    gid = Some(g.trim().to_owned());
                } else if let Some(a) = line.strip_prefix("artifactId=") {
                    aid = Some(a.trim().to_owned());
                }
            }
            if let Some(v) = ver {
                if let (Some(g), Some(a)) = (gid, aid) {
                    out.insert(format!("{g}:{a}"), v.clone());
                }
                out.insert(name.to_owned(), v);
            }
        }
    };

    if archive_or_dir.is_file()
        && let Ok(f) = File::open(archive_or_dir)
        && let Ok(mut zf) = ZipArchive::new(f)
    {
        for i in 0..zf.len().min(4096) {
            let Ok(mut e) = zf.by_index(i) else {
                continue;
            };
            if e.is_dir() || e.size() > 64 * 1024 {
                continue;
            }
            let Ok(nm) = e.name().map(|c| c.into_owned()) else {
                continue;
            };
            let nl = nm.to_ascii_lowercase();
            if nl.ends_with(".version") || nl.ends_with("pom.properties") {
                let mut s = String::new();
                if e.read_to_string(&mut s).is_ok() {
                    record_meta(&nm, &s);
                }
            }
        }
    } else if archive_or_dir.is_dir() {
        let mut stack = vec![archive_or_dir.to_path_buf()];
        while let Some(d) = stack.pop() {
            let Ok(rd) = fs::read_dir(&d) else {
                continue;
            };
            for ent in rd.flatten() {
                let p = ent.path();
                if p.is_dir() {
                    stack.push(p);
                } else if let Some(s) = p.to_str() {
                    let ls = s.to_ascii_lowercase();
                    if (ls.ends_with(".version") || ls.ends_with("pom.properties"))
                        && let Ok(txt) = fs::read_to_string(&p)
                    {
                        record_meta(s, &txt);
                    }
                }
            }
        }
    }
    out
}

pub fn enrich_report_versions(
    report: &mut OssResolutionReport,
    archive_versions: &BTreeMap<String, String>,
) {
    if archive_versions.is_empty() {
        return;
    }
    for lib in &mut report.detected_libraries {
        if lib.detected_version.is_some() {
            continue;
        }
        let ga = lib
            .package_coord
            .rsplit_once(':')
            .map(|(x, _)| x)
            .unwrap_or(&lib.package_coord);
        if let Some(v) = archive_versions.get(ga) {
            lib.detected_version = Some(v.clone());
            continue;
        }
        let colon_under = ga.replace(':', "_");
        if let Some(v) = archive_versions.get(&colon_under) {
            lib.detected_version = Some(v.clone());
            continue;
        }
        for (k, v) in archive_versions {
            if k.contains(ga) || (!colon_under.is_empty() && k.contains(&colon_under)) {
                lib.detected_version = Some(v.clone());
                break;
            }
        }
    }
}

pub fn detect_heuristic_third_party(
    class_descriptors: &[String],
    app_namespaces: &[String],
    already_matched_prefixes: &[String],
) -> Vec<HeuristicSdkCandidate> {
    let mut clusters: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for raw in class_descriptors {
        let dotted = normalize_class_dotted(raw);
        if app_namespaces.iter().any(|ns| dotted.starts_with(ns)) {
            continue;
        }
        if already_matched_prefixes
            .iter()
            .any(|p| dotted.starts_with(p))
        {
            continue;
        }
        if dotted.starts_with("android.")
            || dotted.starts_with("java.")
            || dotted.starts_with("javax.")
            || dotted.starts_with("dalvik.")
        {
            continue;
        }
        let parts: Vec<&str> = dotted.split('.').collect();
        if parts.len() >= 3 {
            let root = format!("{}.{}.{}.", parts[0], parts[1], parts[2]);
            clusters.entry(root).or_default().push(dotted);
        }
    }
    let mut out = Vec::new();
    for (prefix, mut items) in clusters {
        items.sort();
        items.dedup();
        if items.len() >= 25 {
            out.push(HeuristicSdkCandidate {
                package_prefix: prefix,
                class_count: items.len(),
                sample_classes: items.into_iter().take(6).collect(),
            });
        }
    }
    out.sort_by(|a, b| b.class_count.cmp(&a.class_count));
    out.truncate(24);
    out
}

pub fn detect_jvm_oss(
    class_descriptors: &[String],
    strings: &[String],
    custom_jni_classes: &[String],
    app_package: Option<&str>,
    policy: OssPolicy,
    oss_cache: Option<&Path>,
) -> OssResolutionReport {
    let mut app_namespaces = Vec::new();
    if let Some(pkg) = app_package {
        let p = pkg.trim();
        if !p.is_empty() {
            app_namespaces.push(format!("{p}."));
        }
    }

    let jni_set: BTreeSet<String> = custom_jni_classes
        .iter()
        .map(|s| normalize_class_dotted(s))
        .collect();

    let mut hits: BTreeMap<&'static str, Vec<String>> = BTreeMap::new();
    let mut modded: BTreeMap<&'static str, Vec<String>> = BTreeMap::new();
    let mut matched_prefixes_all = Vec::new();

    for raw in class_descriptors {
        let dotted = normalize_class_dotted(raw);
        if app_namespaces.iter().any(|ns| dotted.starts_with(ns)) {
            continue;
        }
        for entry in CATALOG
            .iter()
            .filter(|e| e.ecosystem == OssEcosystem::MavenGradle)
        {
            if entry.prefixes.iter().any(|p| dotted.starts_with(p)) {
                let list = hits.entry(entry.id).or_default();
                if list.len() < 16 && !list.contains(&dotted) {
                    list.push(dotted.clone());
                }
                if jni_set.contains(&dotted) {
                    let m = modded.entry(entry.id).or_default();
                    if !m.contains(&dotted) {
                        m.push(dotted.clone());
                    }
                }
                break;
            }
        }
    }

    let mut detected = Vec::new();
    for entry in CATALOG
        .iter()
        .filter(|e| e.ecosystem == OssEcosystem::MavenGradle)
    {
        let Some(ev) = hits.remove(entry.id) else {
            continue;
        };
        for p in entry.prefixes {
            matched_prefixes_all.push((*p).to_owned());
        }
        let mut modified_items = modded.remove(entry.id).unwrap_or_default();
        if let Some(cache) = oss_cache
            && cache_has_lib(Some(cache), entry.id)
        {
            let upstream = collect_cache_identifiers(cache, entry.id);
            if !upstream.is_empty() {
                for item in &ev {
                    let simple = bare_method_or_symbol(item);
                    if simple.len() > 2
                        && !upstream.contains(simple)
                        && !modified_items.contains(item)
                    {
                        modified_items.push(item.clone());
                    }
                }
            }
        }
        let ver = entry
            .version_markers
            .iter()
            .find_map(|m| probe_version_after(strings, m));
        let strategy = choose_strategy(entry.id, policy, oss_cache);
        let mod_cnt = modified_items.len();
        detected.push(DetectedOssLibrary {
            id: entry.id.to_owned(),
            display_name: entry.display_name.to_owned(),
            ecosystem: entry.ecosystem,
            category: entry.category.to_owned(),
            detected_version: ver,
            package_coord: entry.package_coord.to_owned(),
            confidence: if ev.len() >= 3 { "high" } else { "medium" }.to_owned(),
            evidence: ev,
            matched_prefixes: entry.prefixes.iter().map(|p| (*p).to_owned()).collect(),
            modified_items,
            strategy: match strategy {
                OssResolutionStrategy::SourceGrafted { grafted_files, .. } => {
                    OssResolutionStrategy::SourceGrafted {
                        grafted_files,
                        modified_items: mod_cnt,
                    }
                }
                other => other,
            },
        });
    }

    let heuristic_third_party =
        detect_heuristic_third_party(class_descriptors, &app_namespaces, &matched_prefixes_all);
    let modified_oss_items = detected.iter().map(|d| d.modified_items.len()).sum();
    OssResolutionReport {
        policy: policy.as_str().to_owned(),
        app_namespaces,
        detected_libraries: detected,
        skipped_unmodified_items: 0,
        modified_oss_items,
        grafted_files: Vec::new(),
        emitted_manifests: Vec::new(),
        stripped_libraries: Vec::new(),
        heuristic_third_party,
    }
}

pub fn detect_dotnet_oss(
    type_names: &[String],
    assembly_refs: &[String],
    app_namespaces: Vec<String>,
    policy: OssPolicy,
    oss_cache: Option<&Path>,
) -> OssResolutionReport {
    let mut hits: BTreeMap<&'static str, Vec<String>> = BTreeMap::new();
    for t in type_names.iter().chain(assembly_refs.iter()) {
        let clean = t.trim();
        if app_namespaces.iter().any(|ns| clean.starts_with(ns)) {
            continue;
        }
        for entry in CATALOG
            .iter()
            .filter(|e| e.ecosystem == OssEcosystem::NuGet)
        {
            if entry
                .prefixes
                .iter()
                .any(|p| clean.starts_with(p) || clean == p.trim_end_matches('.'))
            {
                let ev = hits.entry(entry.id).or_default();
                if ev.len() < 16 && !ev.contains(&clean.to_owned()) {
                    ev.push(clean.to_owned());
                }
                break;
            }
        }
    }

    let mut detected = Vec::new();
    for entry in CATALOG
        .iter()
        .filter(|e| e.ecosystem == OssEcosystem::NuGet)
    {
        let Some(ev) = hits.remove(entry.id) else {
            continue;
        };
        let mut modified_items = Vec::new();
        if let Some(cache) = oss_cache
            && cache_has_lib(Some(cache), entry.id)
        {
            let upstream = collect_cache_identifiers(cache, entry.id);
            for item in &ev {
                let bare = bare_method_or_symbol(item);
                if bare.len() > 2 && !upstream.is_empty() && !upstream.contains(bare) {
                    modified_items.push(item.clone());
                }
            }
        }
        let ver = entry
            .version_markers
            .iter()
            .find_map(|m| probe_version_after(type_names, m));
        let strategy = choose_strategy(entry.id, policy, oss_cache);
        let mod_cnt = modified_items.len();
        detected.push(DetectedOssLibrary {
            id: entry.id.to_owned(),
            display_name: entry.display_name.to_owned(),
            ecosystem: entry.ecosystem,
            category: entry.category.to_owned(),
            detected_version: ver,
            package_coord: entry.package_coord.to_owned(),
            confidence: if ev.len() >= 2 { "high" } else { "medium" }.to_owned(),
            evidence: ev,
            matched_prefixes: entry.prefixes.iter().map(|p| (*p).to_owned()).collect(),
            modified_items,
            strategy: match strategy {
                OssResolutionStrategy::SourceGrafted { grafted_files, .. } => {
                    OssResolutionStrategy::SourceGrafted {
                        grafted_files,
                        modified_items: mod_cnt,
                    }
                }
                other => other,
            },
        });
    }

    let modified_oss_items = detected.iter().map(|d| d.modified_items.len()).sum();
    OssResolutionReport {
        policy: policy.as_str().to_owned(),
        app_namespaces,
        detected_libraries: detected,
        skipped_unmodified_items: 0,
        modified_oss_items,
        grafted_files: Vec::new(),
        emitted_manifests: Vec::new(),
        stripped_libraries: Vec::new(),
        heuristic_third_party: Vec::new(),
    }
}

pub fn extract_ascii_strings_bounded(bytes: &[u8], limit: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let mut cur = Vec::new();
    for &b in bytes.iter().take(MAX_VERSION_PROBE_BYTES) {
        if b.is_ascii_graphic() || b == b' ' {
            if cur.len() < 160 {
                cur.push(b);
            }
        } else {
            if cur.len() >= 5
                && let Ok(s) = std::str::from_utf8(&cur)
                && s.chars().any(|c| c.is_ascii_alphabetic())
                && seen.insert(s.to_owned())
            {
                out.push(s.to_owned());
                if out.len() >= limit {
                    break;
                }
            }
            cur.clear();
        }
    }
    out
}

pub fn detect_native_oss(
    symbols: &[String],
    strings: &[String],
    crypto_tags: &[String],
    policy: OssPolicy,
    oss_cache: Option<&Path>,
) -> OssResolutionReport {
    detect_native_oss_with_filename("", symbols, strings, crypto_tags, policy, oss_cache)
}

pub fn detect_native_oss_with_filename(
    binary_filename: &str,
    symbols: &[String],
    strings: &[String],
    crypto_tags: &[String],
    policy: OssPolicy,
    oss_cache: Option<&Path>,
) -> OssResolutionReport {
    let fname_lower = binary_filename.to_ascii_lowercase();
    let mut detected = Vec::new();
    for entry in CATALOG
        .iter()
        .filter(|e| e.ecosystem == OssEcosystem::CMakeNative)
    {
        let mut ev = Vec::new();
        if !fname_lower.is_empty()
            && entry
                .native_stems
                .iter()
                .any(|stem| fname_lower.contains(&stem.to_ascii_lowercase()))
        {
            ev.push(format!("binary_filename:{binary_filename}"));
        }
        for sym in symbols {
            if entry.prefixes.iter().any(|p| sym.contains(p)) && ev.len() < 16 && !ev.contains(sym)
            {
                ev.push(sym.clone());
            }
        }
        let ver = entry
            .version_markers
            .iter()
            .find_map(|m| probe_version_after(strings, m));
        if ev.is_empty() && ver.is_some() {
            ev.push(format!("version_banner:{}", ver.as_deref().unwrap_or("")));
        }
        if ev.is_empty() {
            continue;
        }

        let mut modified_items = Vec::new();
        if !entry.crypto_expected && !crypto_tags.is_empty() {
            for sym in &ev {
                if sym.starts_with("Java_") {
                    modified_items.push(sym.clone());
                }
            }
        }
        if let Some(cache) = oss_cache
            && cache_has_lib(Some(cache), entry.id)
        {
            let upstream = collect_cache_identifiers(cache, entry.id);
            if !upstream.is_empty() {
                for sym in symbols {
                    if entry.prefixes.iter().any(|p| sym.contains(p)) {
                        let bare = bare_method_or_symbol(sym);
                        if bare.len() > 2
                            && !upstream.contains(bare)
                            && !modified_items.contains(sym)
                        {
                            modified_items.push(sym.clone());
                        }
                    }
                }
            }
        }
        let strategy = choose_strategy(entry.id, policy, oss_cache);
        let mod_cnt = modified_items.len();
        detected.push(DetectedOssLibrary {
            id: entry.id.to_owned(),
            display_name: entry.display_name.to_owned(),
            ecosystem: entry.ecosystem,
            category: entry.category.to_owned(),
            detected_version: ver,
            package_coord: entry.package_coord.to_owned(),
            confidence: if ev.len() >= 2 { "high" } else { "medium" }.to_owned(),
            evidence: ev,
            matched_prefixes: entry.prefixes.iter().map(|p| (*p).to_owned()).collect(),
            modified_items,
            strategy: match strategy {
                OssResolutionStrategy::SourceGrafted { grafted_files, .. } => {
                    OssResolutionStrategy::SourceGrafted {
                        grafted_files,
                        modified_items: mod_cnt,
                    }
                }
                other => other,
            },
        });
    }

    let modified_oss_items = detected.iter().map(|d| d.modified_items.len()).sum();
    OssResolutionReport {
        policy: policy.as_str().to_owned(),
        app_namespaces: Vec::new(),
        detected_libraries: detected,
        skipped_unmodified_items: 0,
        modified_oss_items,
        grafted_files: Vec::new(),
        emitted_manifests: Vec::new(),
        stripped_libraries: Vec::new(),
        heuristic_third_party: Vec::new(),
    }
}

pub fn detect_apple_oss(
    frameworks_and_dylibs: &[String],
    swift_and_objc_symbols: &[String],
    policy: OssPolicy,
    oss_cache: Option<&Path>,
) -> OssResolutionReport {
    let mut detected = Vec::new();
    for entry in CATALOG
        .iter()
        .filter(|e| e.ecosystem == OssEcosystem::SwiftPmCocoaPods)
    {
        let mut ev = Vec::new();
        for fw in frameworks_and_dylibs {
            if (entry
                .native_stems
                .iter()
                .any(|st| fw.eq_ignore_ascii_case(st))
                || entry.prefixes.iter().any(|p| fw.contains(p)))
                && ev.len() < 16
                && !ev.contains(fw)
            {
                ev.push(fw.clone());
            }
        }
        for sym in swift_and_objc_symbols {
            if entry.prefixes.iter().any(|p| sym.contains(p)) && ev.len() < 16 && !ev.contains(sym)
            {
                ev.push(sym.clone());
            }
        }
        if ev.is_empty() {
            continue;
        }
        let strategy = choose_strategy(entry.id, policy, oss_cache);
        detected.push(DetectedOssLibrary {
            id: entry.id.to_owned(),
            display_name: entry.display_name.to_owned(),
            ecosystem: entry.ecosystem,
            category: entry.category.to_owned(),
            detected_version: None,
            package_coord: entry.package_coord.to_owned(),
            confidence: if ev.len() >= 2 { "high" } else { "medium" }.to_owned(),
            evidence: ev,
            matched_prefixes: entry.prefixes.iter().map(|p| (*p).to_owned()).collect(),
            modified_items: Vec::new(),
            strategy,
        });
    }
    OssResolutionReport {
        policy: policy.as_str().to_owned(),
        app_namespaces: Vec::new(),
        detected_libraries: detected,
        skipped_unmodified_items: 0,
        modified_oss_items: 0,
        grafted_files: Vec::new(),
        emitted_manifests: Vec::new(),
        stripped_libraries: Vec::new(),
        heuristic_third_party: Vec::new(),
    }
}

pub fn detect_dart_oss(
    package_uris: &[String],
    policy: OssPolicy,
    oss_cache: Option<&Path>,
) -> OssResolutionReport {
    let mut detected = Vec::new();
    for entry in CATALOG
        .iter()
        .filter(|e| e.ecosystem == OssEcosystem::DartPub)
    {
        let mut ev = Vec::new();
        for uri in package_uris {
            if entry.prefixes.iter().any(|p| uri.starts_with(p))
                && ev.len() < 16
                && !ev.contains(uri)
            {
                ev.push(uri.clone());
            }
        }
        if ev.is_empty() {
            continue;
        }
        let strategy = choose_strategy(entry.id, policy, oss_cache);
        detected.push(DetectedOssLibrary {
            id: entry.id.to_owned(),
            display_name: entry.display_name.to_owned(),
            ecosystem: entry.ecosystem,
            category: entry.category.to_owned(),
            detected_version: None,
            package_coord: entry.package_coord.to_owned(),
            confidence: "high".to_owned(),
            evidence: ev,
            matched_prefixes: entry.prefixes.iter().map(|p| (*p).to_owned()).collect(),
            modified_items: Vec::new(),
            strategy,
        });
    }

    OssResolutionReport {
        policy: policy.as_str().to_owned(),
        app_namespaces: Vec::new(),
        detected_libraries: detected,
        skipped_unmodified_items: 0,
        modified_oss_items: 0,
        grafted_files: Vec::new(),
        emitted_manifests: Vec::new(),
        stripped_libraries: Vec::new(),
        heuristic_third_party: Vec::new(),
    }
}

pub fn detect_custom_catalog_oss(
    custom: &[CustomCatalogEntry],
    haystacks: &[String],
    policy: OssPolicy,
    oss_cache: Option<&Path>,
) -> OssResolutionReport {
    let mut detected = Vec::new();
    for entry in custom {
        let mut ev = Vec::new();
        for h in haystacks {
            let dotted = normalize_class_dotted(h);
            if (entry
                .prefixes
                .iter()
                .any(|p| dotted.starts_with(p) || h.contains(p))
                || entry
                    .native_stems
                    .iter()
                    .any(|s| h.to_ascii_lowercase().contains(&s.to_ascii_lowercase())))
                && ev.len() < 16
                && !ev.contains(&dotted)
            {
                ev.push(dotted);
            }
        }
        if ev.is_empty() {
            continue;
        }
        let ver = entry
            .version_markers
            .iter()
            .find_map(|m| probe_version_after(haystacks, m));
        let strategy = choose_strategy(&entry.id, policy, oss_cache);
        detected.push(DetectedOssLibrary {
            id: entry.id.clone(),
            display_name: entry.display_name.clone(),
            ecosystem: entry.ecosystem,
            category: if entry.category.is_empty() {
                "custom".into()
            } else {
                entry.category.clone()
            },
            detected_version: ver,
            package_coord: entry.package_coord.clone(),
            confidence: "high".into(),
            evidence: ev,
            matched_prefixes: entry.prefixes.clone(),
            modified_items: Vec::new(),
            strategy,
        });
    }
    OssResolutionReport {
        policy: policy.as_str().to_owned(),
        app_namespaces: Vec::new(),
        detected_libraries: detected,
        skipped_unmodified_items: 0,
        modified_oss_items: 0,
        grafted_files: Vec::new(),
        emitted_manifests: Vec::new(),
        stripped_libraries: Vec::new(),
        heuristic_third_party: Vec::new(),
    }
}

pub fn merge_oss_reports(
    policy: OssPolicy,
    app_namespaces: Vec<String>,
    parts: Vec<OssResolutionReport>,
) -> OssResolutionReport {
    let mut by_id: BTreeMap<String, DetectedOssLibrary> = BTreeMap::new();
    let mut skipped_total = 0usize;
    let mut grafted = BTreeSet::new();
    let mut manifests = BTreeSet::new();
    let mut heuristics: BTreeMap<String, HeuristicSdkCandidate> = BTreeMap::new();

    for rep in parts {
        skipped_total += rep.skipped_unmodified_items;
        for g in rep.grafted_files {
            grafted.insert(g);
        }
        for m in rep.emitted_manifests {
            manifests.insert(m);
        }
        for h in rep.heuristic_third_party {
            heuristics
                .entry(h.package_prefix.clone())
                .and_modify(|e| e.class_count = e.class_count.max(h.class_count))
                .or_insert(h);
        }
        for lib in rep.detected_libraries {
            by_id
                .entry(lib.id.clone())
                .and_modify(|existing| {
                    for e in &lib.evidence {
                        if existing.evidence.len() < 24 && !existing.evidence.contains(e) {
                            existing.evidence.push(e.clone());
                        }
                    }
                    for m in &lib.modified_items {
                        if !existing.modified_items.contains(m) {
                            existing.modified_items.push(m.clone());
                        }
                    }
                    if existing.detected_version.is_none() {
                        existing.detected_version = lib.detected_version.clone();
                    }
                })
                .or_insert(lib);
        }
    }
    let detected_libraries: Vec<DetectedOssLibrary> = by_id.into_values().collect();
    let modified_oss_items = detected_libraries
        .iter()
        .map(|l| l.modified_items.len())
        .sum();
    OssResolutionReport {
        policy: policy.as_str().to_owned(),
        app_namespaces,
        detected_libraries,
        skipped_unmodified_items: skipped_total,
        modified_oss_items,
        grafted_files: grafted.into_iter().collect(),
        emitted_manifests: manifests.into_iter().collect(),
        stripped_libraries: Vec::new(),
        heuristic_third_party: heuristics.into_values().collect(),
    }
}

/// Decide how a class or native symbol should be handled under the active `OssPolicy`.
pub fn classify_symbol_or_class(
    name_or_desc: &str,
    report: &OssResolutionReport,
    policy: OssPolicy,
    has_app_or_modified: bool,
    explicit_filter_active: bool,
) -> ItemDisposition {
    let dotted = normalize_class_dotted(name_or_desc);
    if report
        .app_namespaces
        .iter()
        .any(|ns| dotted.starts_with(ns) || name_or_desc.starts_with(ns))
    {
        return ItemDisposition::AppCode;
    }

    for lib in &report.detected_libraries {
        if lib
            .modified_items
            .iter()
            .any(|m| m == &dotted || m == name_or_desc)
        {
            return ItemDisposition::ModifiedOss(lib.id.clone());
        }
        let matches_prefix = lib
            .matched_prefixes
            .iter()
            .any(|p| dotted.starts_with(p) || name_or_desc.contains(p));
        if matches_prefix {
            if matches!(
                lib.strategy,
                OssResolutionStrategy::StrippedWithNoopShim { .. }
            ) {
                return ItemDisposition::SkipUnmodifiedOss(lib.id.clone());
            }
            return match policy {
                OssPolicy::Decompile => ItemDisposition::ThirdPartyDecompile(lib.id.clone()),
                OssPolicy::Auto | OssPolicy::Replace | OssPolicy::Graft | OssPolicy::Stub => {
                    if !has_app_or_modified || explicit_filter_active {
                        ItemDisposition::AppCode
                    } else {
                        ItemDisposition::SkipUnmodifiedOss(lib.id.clone())
                    }
                }
            };
        }
    }
    ItemDisposition::AppCode
}

fn lib_matches_strip_token(lib: &DetectedOssLibrary, tok: &str) -> bool {
    let lt = tok.trim().to_ascii_lowercase();
    if lt.is_empty() {
        return false;
    }
    if lt == "all-ads" && lib.category == "ads" {
        return true;
    }
    if lt == lib.id.to_ascii_lowercase() || lt == lib.category.to_ascii_lowercase() {
        return true;
    }
    if lt == "admob"
        && (lib.id.contains("admob") || lib.display_name.to_ascii_lowercase().contains("admob"))
    {
        return true;
    }
    if lt == "firebase" && lib.id.contains("firebase") {
        return true;
    }
    if lt == "opencv" && lib.id.contains("opencv") {
        return true;
    }
    if lt == "ffmpeg" && lib.id.contains("ffmpeg") {
        return true;
    }
    lib.id.to_ascii_lowercase().contains(&lt)
        || lib.display_name.to_ascii_lowercase().contains(&lt)
        || lib
            .matched_prefixes
            .iter()
            .any(|p| p.to_ascii_lowercase().contains(&lt))
}

fn strip_manifest_elements_for_tokens(xml: &str, tokens: &[String]) -> (String, usize) {
    let mut patterns: Vec<String> = Vec::new();
    for t in tokens {
        let lt = t.to_ascii_lowercase();
        if lt.contains("admob") || lt == "ads" || lt == "all-ads" {
            patterns.extend([
                "com.google.android.gms.ads".into(),
                "com.google.android.gms.permission.AD_ID".into(),
                "AdActivity".into(),
            ]);
        }
        if lt.contains("applovin") || lt == "ads" || lt == "all-ads" {
            patterns.push("com.applovin".into());
        }
        if lt.contains("firebase") {
            patterns.push("com.google.firebase".into());
            patterns.push("com.google.android.gms.measurement".into());
        }
        if lt.contains("facebook") || lt == "ads" || lt == "all-ads" {
            patterns.push("com.facebook.ads".into());
        }
        patterns.push(lt);
    }

    let mut out = String::with_capacity(xml.len());
    let mut removed = 0usize;
    let mut lines = xml.lines().peekable();
    while let Some(line) = lines.next() {
        let trimmed = line.trim();
        let lower_line = trimmed.to_ascii_lowercase();
        let matches_target = patterns
            .iter()
            .any(|p| !p.is_empty() && lower_line.contains(p));
        let is_component = trimmed.starts_with("<activity")
            || trimmed.starts_with("<service")
            || trimmed.starts_with("<provider")
            || trimmed.starts_with("<receiver")
            || trimmed.starts_with("<meta-data")
            || trimmed.starts_with("<uses-permission");

        if is_component && matches_target {
            removed += 1;
            if trimmed.ends_with("/>") {
                continue;
            }
            let tag_name = trimmed[1..]
                .split(|c: char| c.is_whitespace() || c == '>')
                .next()
                .unwrap_or("activity");
            let end_tag = format!("</{tag_name}>");
            if !trimmed.contains(&end_tag) {
                for inner in lines.by_ref() {
                    if inner.contains(&end_tag) {
                        break;
                    }
                }
            }
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    (out, removed)
}

pub fn apply_oss_strip_and_emit_shims(
    output_dir: &Path,
    report: &mut OssResolutionReport,
    strip_spec: &[String],
) -> Result<OssStripReport> {
    if strip_spec.is_empty() {
        return Ok(OssStripReport {
            stripped_ids: Vec::new(),
            shim_files_emitted: Vec::new(),
            manifest_entries_removed: 0,
            sources_cleaned: 0,
        });
    }

    let tokens: Vec<String> = strip_spec
        .iter()
        .flat_map(|s| s.split(','))
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();

    let mut stripped_ids = Vec::new();
    let mut shim_files_emitted = Vec::new();

    // Strip AndroidManifest.xml components cleanly
    let mut manifest_entries_removed = 0usize;
    let manifest_path = output_dir.join("android/AndroidManifest.xml");
    if manifest_path.is_file()
        && let Ok(xml) = fs::read_to_string(&manifest_path)
    {
        let (cleaned_xml, cnt) = strip_manifest_elements_for_tokens(&xml, &tokens);
        if cnt > 0 {
            fs::write(&manifest_path, cleaned_xml)?;
            manifest_entries_removed = cnt;
        }
    }

    // Collect stripped prefix targets and emit compilable No-Op Shims under `shims/`
    let shim_java_dir = output_dir.join("shims/java/cuts/noop");
    let shim_cs_dir = output_dir.join("shims/csharp");
    let shim_swift_dir = output_dir.join("shims/swift");

    for lib in &mut report.detected_libraries {
        if !tokens.iter().any(|t| lib_matches_strip_token(lib, t)) {
            continue;
        }
        stripped_ids.push(lib.id.clone());
        let mut here_shims = Vec::new();
        let safe_id = lib
            .id
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect::<String>();

        match lib.ecosystem {
            OssEcosystem::MavenGradle => {
                fs::create_dir_all(&shim_java_dir)?;
                let mut cls_names = Vec::new();
                if lib.id == "google_admob" {
                    cls_names.extend(["MobileAds", "AdRequest", "InterstitialAd", "AdView"]);
                } else if lib.id.starts_with("firebase") {
                    cls_names.extend(["FirebaseApp", "FirebaseAnalytics", "FirebaseCrashlytics"]);
                } else if lib.id.starts_with("opencv") {
                    cls_names.extend(["OpenCVLoader", "Mat", "Imgproc"]);
                } else if lib.id == "applovin" {
                    cls_names.extend(["AppLovinSdk", "MaxAdView"]);
                } else {
                    cls_names.push("ThirdPartyNoop");
                }
                for cls in cls_names {
                    let fname = format!("{safe_id}_{cls}.java");
                    let path = shim_java_dir.join(&fname);
                    let src = format!(
                        "// Auto-generated No-Op Shim by Cuts Anything (`--oss-strip {}`)\npackage cuts.noop;\n\npublic class {safe_id}_{cls} {{\n    public static void initialize(Object... args) {{}}\n    public static boolean initDebug() {{ return true; }}\n    public static void logEvent(String name, Object params) {{}}\n    public static {safe_id}_{cls} getInstance(Object... args) {{ return new {safe_id}_{cls}(); }}\n    public {safe_id}_{cls} build() {{ return this; }}\n}}\n",
                        lib.id
                    );
                    fs::write(&path, src)?;
                    let rel = format!("shims/java/cuts/noop/{fname}");
                    here_shims.push(rel.clone());
                    shim_files_emitted.push(rel);
                }
            }
            OssEcosystem::NuGet => {
                fs::create_dir_all(&shim_cs_dir)?;
                let fname = format!("Noop_{safe_id}.cs");
                let path = shim_cs_dir.join(&fname);
                let src = format!(
                    "// Auto-generated C# No-Op Shim (`--oss-strip {}`)\nnamespace Cuts.Noop {{\n    public static class Noop_{safe_id} {{\n        public static void Initialize() {{}}\n        public static bool IsReady() => true;\n    }}\n}}\n",
                    lib.id
                );
                fs::write(&path, src)?;
                let rel = format!("shims/csharp/{fname}");
                here_shims.push(rel.clone());
                shim_files_emitted.push(rel);
            }
            OssEcosystem::SwiftPmCocoaPods => {
                fs::create_dir_all(&shim_swift_dir)?;
                let fname = format!("Noop_{safe_id}.swift");
                let path = shim_swift_dir.join(&fname);
                let src = format!(
                    "// Auto-generated Swift No-Op Shim (`--oss-strip {}`)\nimport Foundation\n\npublic enum Noop_{safe_id} {{\n    public static func start(_ completion: (() -> Void)? = nil) {{ completion?() }}\n    public static func load() {{}}\n}}\n",
                    lib.id
                );
                fs::write(&path, src)?;
                let rel = format!("shims/swift/{fname}");
                here_shims.push(rel.clone());
                shim_files_emitted.push(rel);
            }
            OssEcosystem::CMakeNative => {
                let inc_dir = output_dir.join("shims/cpp");
                fs::create_dir_all(&inc_dir)?;
                let fname = format!("noop_{safe_id}.h");
                let path = inc_dir.join(&fname);
                let src = format!(
                    "#pragma once\n// Auto-generated C/C++ No-Op Shim (`--oss-strip {}`)\nstatic inline int cuts_noop_{safe_id}(void) {{ return 0; }}\n",
                    lib.id
                );
                fs::write(&path, src)?;
                let rel = format!("shims/cpp/{fname}");
                here_shims.push(rel.clone());
                shim_files_emitted.push(rel);
            }
            _ => {}
        }

        lib.strategy = OssResolutionStrategy::StrippedWithNoopShim {
            shim_files: here_shims,
            stripped_manifest_items: manifest_entries_removed,
        };
    }

    report.stripped_libraries = stripped_ids.clone();
    Ok(OssStripReport {
        stripped_ids,
        shim_files_emitted,
        manifest_entries_removed,
        sources_cleaned: 0,
    })
}

fn sanitize_rel_component(raw: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in raw.components() {
        if let std::path::Component::Normal(s) = c {
            out.push(s);
        }
    }
    out
}

/// Copy matching upstream source/header files from `--oss-cache <DIR>/<lib.id>/` into `third_party/<lib.id>/`.
pub fn graft_from_oss_cache(
    output_dir: &Path,
    oss_cache: &Path,
    report: &mut OssResolutionReport,
) -> Result<Vec<String>> {
    let mut copied = Vec::new();
    let mut total_bytes = 0usize;
    for lib in &mut report.detected_libraries {
        if matches!(
            lib.strategy,
            OssResolutionStrategy::StrippedWithNoopShim { .. }
        ) {
            continue;
        }
        let src_dir = oss_cache.join(&lib.id);
        if !src_dir.is_dir() {
            continue;
        }
        let dst_dir = output_dir.join("third_party").join(&lib.id);
        fs::create_dir_all(&dst_dir)?;
        let mut count = 0usize;
        let mut stack = vec![src_dir.clone()];
        while let Some(cur) = stack.pop() {
            let Ok(rd) = fs::read_dir(&cur) else {
                continue;
            };
            for ent in rd.flatten() {
                let p = ent.path();
                if p.is_dir() {
                    stack.push(p);
                    continue;
                }
                if count >= MAX_GRAFT_FILES_PER_LIB || total_bytes >= MAX_GRAFT_TOTAL_BYTES {
                    break;
                }
                let Ok(rel) = p.strip_prefix(&src_dir) else {
                    continue;
                };
                let safe_rel = sanitize_rel_component(rel);
                if safe_rel.as_os_str().is_empty() {
                    continue;
                }
                let Ok(bytes) = fs::read(&p) else {
                    continue;
                };
                if total_bytes + bytes.len() > MAX_GRAFT_TOTAL_BYTES {
                    continue;
                }
                let dest = dst_dir.join(&safe_rel);
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&dest, &bytes)?;
                total_bytes += bytes.len();
                count += 1;
                let s = dest.display().to_string();
                report.grafted_files.push(s.clone());
                copied.push(s);
            }
        }
        if count > 0 {
            lib.strategy = OssResolutionStrategy::SourceGrafted {
                grafted_files: count,
                modified_items: lib.modified_items.len(),
            };
        }
    }
    Ok(copied)
}

/// Emit compilable API declaration stubs into `<output_dir>/third_party/stubs/`.
pub fn emit_oss_api_stubs(
    output_dir: &Path,
    report: &mut OssResolutionReport,
) -> Result<Vec<String>> {
    let mut emitted = Vec::new();
    let stub_dir = output_dir.join("third_party/stubs");
    for lib in &mut report.detected_libraries {
        if !matches!(lib.strategy, OssResolutionStrategy::ApiStubEmitted { .. }) {
            continue;
        }
        fs::create_dir_all(&stub_dir)?;
        let (ext, content) = match lib.ecosystem {
            OssEcosystem::CMakeNative => {
                let mut h = String::new();
                let _ = writeln!(h, "#pragma once");
                let _ = writeln!(
                    h,
                    "// Auto-generated Open-Source API stub for {}",
                    lib.display_name
                );
                for sym in &lib.evidence {
                    let clean = sym.split('(').next().unwrap_or(sym).trim();
                    if clean
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    {
                        let _ = writeln!(h, "extern \"C\" int {clean}(void);");
                    }
                }
                ("hpp", h)
            }
            OssEcosystem::NuGet => {
                let mut cs = String::new();
                let _ = writeln!(
                    cs,
                    "// Auto-generated NuGet API stub for {}",
                    lib.package_coord
                );
                let _ = writeln!(
                    cs,
                    "namespace ReconstructedStubs {{ public static class Stub_{} {{}} }}",
                    lib.id
                );
                ("cs", cs)
            }
            OssEcosystem::DartPub => {
                let mut dt = String::new();
                let _ = writeln!(
                    dt,
                    "// Auto-generated Dart API stub for {}",
                    lib.package_coord
                );
                let _ = writeln!(dt, "class Stub_{} {{}}", lib.id);
                ("dart", dt)
            }
            OssEcosystem::SwiftPmCocoaPods => {
                let mut sw = String::new();
                let _ = writeln!(
                    sw,
                    "// Auto-generated SwiftPM API stub for {}",
                    lib.package_coord
                );
                let _ = writeln!(sw, "public enum Stub_{} {{}}", lib.id);
                ("swift", sw)
            }
            _ => {
                let mut j = String::new();
                let _ = writeln!(
                    j,
                    "// Auto-generated Maven/Gradle API stub for {}",
                    lib.package_coord
                );
                let _ = writeln!(j, "package thirdparty.stubs;");
                let _ = writeln!(j, "public interface Stub_{} {{}}", lib.id);
                ("java", j)
            }
        };
        let path = stub_dir.join(format!("{}_stub.{ext}", lib.id));
        fs::write(&path, content)?;
        let p_str = path.display().to_string();
        lib.strategy = OssResolutionStrategy::ApiStubEmitted {
            stub_file: p_str.clone(),
        };
        report.emitted_manifests.push(p_str.clone());
        emitted.push(p_str);
    }
    Ok(emitted)
}

fn official_package_url(
    ecosystem: OssEcosystem,
    coord: &str,
    ver_override: Option<&str>,
) -> Option<String> {
    match ecosystem {
        OssEcosystem::MavenGradle => {
            let parts: Vec<&str> = coord.split(':').collect();
            if parts.len() < 2 {
                return None;
            }
            let gid = parts[0];
            let aid = parts[1];
            let ver = ver_override.unwrap_or_else(|| parts.get(2).copied().unwrap_or("1.0.0"));
            let gpath = gid.replace('.', "/");
            let ext = if gid.starts_with("androidx.")
                || gid.starts_with("com.google.android.")
                || gid.starts_with("com.google.firebase")
                || aid.contains("sdk")
            {
                "aar"
            } else {
                "jar"
            };
            let base = if gid.starts_with("androidx.")
                || gid.starts_with("com.google.android.")
                || gid.starts_with("com.google.firebase")
                || gid.starts_with("com.google.mlkit")
                || gid.starts_with("com.android.billingclient")
            {
                "https://dl.google.com/dl/android/maven2"
            } else {
                "https://repo1.maven.org/maven2"
            };
            Some(format!("{base}/{gpath}/{aid}/{ver}/{aid}-{ver}.{ext}"))
        }
        OssEcosystem::NuGet => {
            let (pkg, def_ver) = coord.split_once(':').unwrap_or((coord, "1.0.0"));
            let ver = ver_override.unwrap_or(def_ver);
            let lp = pkg.to_ascii_lowercase();
            let lv = ver.to_ascii_lowercase();
            Some(format!(
                "https://api.nuget.org/v3-flatcontainer/{lp}/{lv}/{lp}.{lv}.nupkg"
            ))
        }
        OssEcosystem::DartPub => {
            let pkg = coord.split(':').next()?.trim();
            if pkg == "sdk" || pkg == "flutter" {
                return None;
            }
            Some(format!("https://pub.dev/api/packages/{pkg}"))
        }
        _ => None,
    }
}

fn is_allowed_fetch_host(url: &str) -> bool {
    const ALLOWED: &[&str] = &[
        "https://repo1.maven.org/",
        "https://dl.google.com/dl/android/maven2/",
        "https://api.nuget.org/",
        "https://pub.dev/",
    ];
    ALLOWED.iter().any(|p| url.starts_with(p))
}

pub fn resolve_and_fetch_oss_packages(
    target: &Path,
    cache_dir: Option<&Path>,
    do_download: bool,
) -> Result<OssFetchReport> {
    let manifest_path = if target.is_dir() {
        target.join("deps-manifest.json")
    } else {
        target.to_path_buf()
    };
    let report: OssResolutionReport = if manifest_path.is_file() {
        let raw = fs::read_to_string(&manifest_path)?;
        serde_json::from_str(&raw).context("parsing deps-manifest.json")?
    } else {
        bail!("missing deps-manifest.json at {}", manifest_path.display());
    };

    let out_dir = manifest_path.parent().unwrap_or_else(|| Path::new("."));
    let tp_dir = out_dir.join("third_party");
    fs::create_dir_all(&tp_dir)?;

    let mut entries = Vec::new();
    let mut local_hits = 0usize;
    let mut downloaded_count = 0usize;
    let mut ps1 = String::from(
        "# Generated by Cuts Anything OSS Fetcher\nNew-Item -ItemType Directory -Force -Path third_party\\cache | Out-Null\n",
    );
    let mut sh = String::from("#!/usr/bin/env sh\nset -eu\nmkdir -p third_party/cache\n");

    for lib in &report.detected_libraries {
        if matches!(
            lib.strategy,
            OssResolutionStrategy::StrippedWithNoopShim { .. }
        ) {
            continue;
        }
        let coord = lib.package_coord.clone();
        let url = official_package_url(lib.ecosystem, &coord, lib.detected_version.as_deref());
        let mut local_cache_hit = None;
        if let Some(cd) = cache_dir {
            let sub = cd.join(&lib.id);
            if sub.is_dir() {
                local_cache_hit = Some(sub.display().to_string());
                local_hits += 1;
            }
        }
        let mut downloaded_path = None;
        let mut sha_hex = None;
        let mut status = if local_cache_hit.is_some() {
            "cached_locally".to_owned()
        } else if url.is_some() {
            "ready_to_fetch".to_owned()
        } else {
            "toolchain_builtin".to_owned()
        };

        if let Some(ref u) = url {
            let fname = u.rsplit('/').next().unwrap_or("pkg.bin");
            let safe_fname: String = fname
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            let _ = writeln!(
                ps1,
                "curl.exe -fsSL \"{u}\" -o \"third_party\\cache\\{safe_fname}\""
            );
            let _ = writeln!(
                sh,
                "curl -fsSL \"{u}\" -o \"third_party/cache/{safe_fname}\""
            );

            if do_download && local_cache_hit.is_none() && is_allowed_fetch_host(u) {
                let dl_root = cache_dir
                    .map(|p| p.join(&lib.id))
                    .unwrap_or_else(|| tp_dir.join("cache").join(&lib.id));
                fs::create_dir_all(&dl_root)?;
                let dest = dl_root.join(&safe_fname);
                let out = Command::new("curl")
                    .args(["-fsSL", "--max-time", "15", u, "-o"])
                    .arg(&dest)
                    .output();
                if let Ok(o) = out
                    && o.status.success()
                    && let Ok(bytes) = fs::read(&dest)
                    && (bytes.starts_with(b"PK\x03\x04")
                        || bytes.starts_with(b"\x1f\x8b")
                        || bytes.starts_with(b"{"))
                {
                    let hex: String = Sha256::digest(&bytes)
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect();
                    sha_hex = Some(hex);
                    downloaded_path = Some(dest.display().to_string());
                    status = "downloaded_verified".into();
                    downloaded_count += 1;
                } else {
                    status = "download_failed_or_offline".into();
                }
            }
        }

        entries.push(OssFetchEntry {
            id: lib.id.clone(),
            ecosystem: lib.ecosystem,
            package_coord: coord,
            url,
            local_cache_hit,
            downloaded_path,
            sha256: sha_hex,
            status,
        });
    }

    let ps1_path = tp_dir.join("fetch_deps.ps1");
    let sh_path = tp_dir.join("fetch_deps.sh");
    fs::write(&ps1_path, ps1)?;
    fs::write(&sh_path, sh)?;
    let out_manifest = tp_dir.join("oss-fetch-manifest.json");
    let total_libraries = entries.len();
    let res = OssFetchReport {
        status: "complete".into(),
        total_libraries,
        local_hits,
        downloaded_count,
        entries,
        manifest_path: Some(out_manifest.display().to_string()),
        scripts_emitted: vec![
            ps1_path.display().to_string(),
            sh_path.display().to_string(),
        ],
    };
    fs::write(&out_manifest, serde_json::to_string_pretty(&res)?)?;
    Ok(res)
}

pub struct ScopedTempDir(pub PathBuf);

impl ScopedTempDir {
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ScopedTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn create_scoped_temp_dir(prefix: &str) -> std::io::Result<ScopedTempDir> {
    static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let seq = NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("cuts_{prefix}_{pid}_{seq}"));
    fs::create_dir_all(&dir)?;
    Ok(ScopedTempDir(dir))
}

/// Write `deps-manifest.json` and ecosystem dependency build files (`build.gradle.kts`,
/// `Reconstructed.csproj`, `CMakeLists.txt`, `pubspec.yaml`, `apple/Package.swift`).
pub fn emit_build_manifests(
    output_dir: &Path,
    app_package: Option<&str>,
    project_name: &str,
    report: &mut OssResolutionReport,
) -> Result<Vec<String>> {
    fs::create_dir_all(output_dir)?;
    let mut created = Vec::new();

    let active_not_stripped = |l: &&DetectedOssLibrary| {
        !matches!(
            l.strategy,
            OssResolutionStrategy::AstDecompiled
                | OssResolutionStrategy::StrippedWithNoopShim { .. }
        )
    };

    let manifest_path = output_dir.join("deps-manifest.json");
    fs::write(&manifest_path, serde_json::to_string_pretty(report)?)?;
    let m_str = manifest_path.display().to_string();
    report.emitted_manifests.push(m_str.clone());
    created.push(m_str);

    let maven_libs: Vec<&DetectedOssLibrary> = report
        .detected_libraries
        .iter()
        .filter(|l| l.ecosystem == OssEcosystem::MavenGradle && active_not_stripped(l))
        .collect();
    if !maven_libs.is_empty() {
        let mut gradle = String::new();
        let pkg = app_package.unwrap_or("com.reconstructed.app");
        let _ = writeln!(
            gradle,
            "// Auto-generated by Cuts Anything Adaptive OSS Resolver ({})",
            report.policy
        );
        let _ = writeln!(gradle, "plugins {{");
        let _ = writeln!(gradle, "    id(\"com.android.application\")");
        if maven_libs.iter().any(|l| l.id.starts_with("kotlin")) {
            let _ = writeln!(gradle, "    kotlin(\"android\")");
        }
        let _ = writeln!(gradle, "}}");
        let _ = writeln!(gradle, "\nandroid {{");
        let _ = writeln!(gradle, "    namespace = \"{pkg}\"");
        let _ = writeln!(gradle, "    compileSdk = 34");
        let _ = writeln!(gradle, "}}");
        let _ = writeln!(gradle, "\ndependencies {{");
        for lib in maven_libs {
            let coord = if let Some(ref v) = lib.detected_version
                && let Some((ga, _)) = lib.package_coord.rsplit_once(':')
            {
                format!("{ga}:{v}")
            } else {
                lib.package_coord.clone()
            };
            let _ = writeln!(
                gradle,
                "    implementation(\"{coord}\") // {} [{}]",
                lib.display_name,
                lib.evidence.len()
            );
        }
        let _ = writeln!(gradle, "}}");
        let g_path = output_dir.join("build.gradle.kts");
        fs::write(&g_path, gradle)?;
        let s = g_path.display().to_string();
        report.emitted_manifests.push(s.clone());
        created.push(s);
    }

    let nuget_libs: Vec<&DetectedOssLibrary> = report
        .detected_libraries
        .iter()
        .filter(|l| {
            l.ecosystem == OssEcosystem::NuGet && l.id != "dotnet_bcl" && active_not_stripped(l)
        })
        .collect();
    let has_any_csharp = output_dir.join("csharp").is_dir() || !nuget_libs.is_empty();
    if has_any_csharp {
        let mut csproj = String::new();
        let _ = writeln!(csproj, "<Project Sdk=\"Microsoft.NET.Sdk\">");
        let _ = writeln!(csproj, "  <PropertyGroup>");
        let _ = writeln!(csproj, "    <TargetFramework>net8.0</TargetFramework>");
        let _ = writeln!(csproj, "    <AllowUnsafeBlocks>true</AllowUnsafeBlocks>");
        let _ = writeln!(csproj, "  </PropertyGroup>");
        if !nuget_libs.is_empty() {
            let _ = writeln!(csproj, "  <ItemGroup>");
            for lib in nuget_libs {
                let (pkg, def_ver) = lib
                    .package_coord
                    .split_once(':')
                    .unwrap_or((&lib.package_coord, "1.0.0"));
                let ver = lib.detected_version.as_deref().unwrap_or(def_ver);
                let _ = writeln!(
                    csproj,
                    "    <PackageReference Include=\"{pkg}\" Version=\"{ver}\" />"
                );
            }
            let _ = writeln!(csproj, "  </ItemGroup>");
        }
        let _ = writeln!(csproj, "</Project>");
        let c_path = output_dir.join("Reconstructed.csproj");
        fs::write(&c_path, csproj)?;
        let s = c_path.display().to_string();
        report.emitted_manifests.push(s.clone());
        created.push(s);
    }

    let cmake_libs: Vec<&DetectedOssLibrary> = report
        .detected_libraries
        .iter()
        .filter(|l| {
            l.ecosystem == OssEcosystem::CMakeNative
                && l.id != "crt_libcxx"
                && active_not_stripped(l)
        })
        .collect();
    let has_cpp = output_dir.join("cpp").is_dir() || !cmake_libs.is_empty();
    if has_cpp {
        let mut cm = String::new();
        let _ = writeln!(cm, "cmake_minimum_required(VERSION 3.20)");
        let _ = writeln!(cm, "project({project_name}_cpp CXX C)");
        let _ = writeln!(cm, "set(CMAKE_CXX_STANDARD 17)");
        let _ = writeln!(
            cm,
            "file(GLOB_RECURSE APP_CPP_SOURCES \"cpp/src/*.cpp\" \"cpp/src/**/*.cpp\")"
        );
        for lib in &cmake_libs {
            let pkg_root = lib.package_coord.split("::").next().unwrap_or(&lib.id);
            let _ = writeln!(
                cm,
                "# find_package({pkg_root} QUIET) # {} ({})",
                lib.display_name, lib.package_coord
            );
        }
        let _ = writeln!(cm, "if(APP_CPP_SOURCES)");
        let _ = writeln!(
            cm,
            "  add_library({project_name}_recovered STATIC ${{APP_CPP_SOURCES}})"
        );
        let _ = writeln!(
            cm,
            "  target_include_directories({project_name}_recovered PUBLIC cpp/include)"
        );
        let _ = writeln!(cm, "endif()");
        let cm_path = output_dir.join("CMakeLists.txt");
        fs::write(&cm_path, cm)?;
        let s = cm_path.display().to_string();
        report.emitted_manifests.push(s.clone());
        created.push(s);
    }

    let dart_libs: Vec<&DetectedOssLibrary> = report
        .detected_libraries
        .iter()
        .filter(|l| {
            l.ecosystem == OssEcosystem::DartPub && l.id != "dart_sdk" && active_not_stripped(l)
        })
        .collect();
    if !dart_libs.is_empty() || output_dir.join("dart").is_dir() {
        let mut pubspec = String::new();
        let _ = writeln!(pubspec, "name: {project_name}");
        let _ = writeln!(pubspec, "description: Reconstructed Flutter/Dart workspace");
        let _ = writeln!(pubspec, "environment:");
        let _ = writeln!(pubspec, "  sdk: '>=3.0.0 <4.0.0'");
        let _ = writeln!(pubspec, "dependencies:");
        for lib in dart_libs {
            if lib.id == "flutter_framework" {
                let _ = writeln!(pubspec, "  flutter:");
                let _ = writeln!(pubspec, "    sdk: flutter");
            } else {
                let _ = writeln!(pubspec, "  {}", lib.package_coord);
            }
        }
        let p_path = output_dir.join("pubspec.yaml");
        fs::write(&p_path, pubspec)?;
        let s = p_path.display().to_string();
        report.emitted_manifests.push(s.clone());
        created.push(s);
    }

    Ok(created)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_jvm_oss_flags_forked_jni_and_emits_manifests() {
        let descs = vec![
            "Lcom/mygame/net/LoginApi;".to_owned(),
            "Landroidx/appcompat/app/AppCompatActivity;".to_owned(),
            "Lokhttp3/OkHttpClient;".to_owned(),
            "Lcom/bumptech/glide/Glide;".to_owned(),
        ];
        let strings = vec!["okhttp/4.11.0".to_owned()];
        let custom_jni = vec!["Lokhttp3/OkHttpClient;".to_owned()];

        let mut rep = detect_jvm_oss(
            &descs,
            &strings,
            &custom_jni,
            Some("com.mygame"),
            OssPolicy::Auto,
            None,
        );
        assert!(
            rep.detected_libraries
                .iter()
                .any(|l| l.id == "androidx_appcompat")
        );
        let okhttp = rep
            .detected_libraries
            .iter()
            .find(|l| l.id == "okhttp3")
            .unwrap();
        assert_eq!(okhttp.detected_version.as_deref(), Some("4.11.0"));
        assert_eq!(okhttp.modified_items, vec!["okhttp3.OkHttpClient"]);
        assert_eq!(rep.modified_oss_items, 1);

        assert_eq!(
            classify_symbol_or_class(
                "Lcom/mygame/net/LoginApi;",
                &rep,
                OssPolicy::Auto,
                true,
                false
            ),
            ItemDisposition::AppCode
        );
        assert_eq!(
            classify_symbol_or_class("Lokhttp3/OkHttpClient;", &rep, OssPolicy::Auto, true, false),
            ItemDisposition::ModifiedOss("okhttp3".to_owned())
        );
        assert_eq!(
            classify_symbol_or_class(
                "Landroidx/appcompat/app/AppCompatActivity;",
                &rep,
                OssPolicy::Auto,
                true,
                false
            ),
            ItemDisposition::SkipUnmodifiedOss("androidx_appcompat".to_owned())
        );
        assert_eq!(
            classify_symbol_or_class(
                "Landroidx/appcompat/app/AppCompatActivity;",
                &rep,
                OssPolicy::Auto,
                false,
                false
            ),
            ItemDisposition::AppCode
        );

        let dir = create_scoped_temp_dir("oss_resolver_manifest").unwrap();
        let written =
            emit_build_manifests(dir.path(), Some("com.mygame"), "mygame", &mut rep).unwrap();
        assert!(!written.is_empty());
        let gradle = fs::read_to_string(dir.path().join("build.gradle.kts")).unwrap();
        assert!(gradle.contains("com.squareup.okhttp3:okhttp:4.11.0"));
        assert!(gradle.contains("androidx.appcompat:appcompat:1.6.1"));
    }

    #[test]
    fn grafts_upstream_cache_and_flags_divergent_native_symbol() {
        let dir = create_scoped_temp_dir("oss_cache_graft").unwrap();
        let cache = dir.path().join("cache");
        let out = dir.path().join("out");
        fs::create_dir_all(cache.join("openssl_boringssl")).unwrap();
        fs::write(
            cache.join("openssl_boringssl/evp.h"),
            "int EVP_DigestInit_ex(void* ctx, void* type);\n",
        )
        .unwrap();

        let syms = vec![
            "EVP_DigestInit_ex".to_owned(),
            "EVP_CustomBackdoorSign".to_owned(),
        ];
        let strings = vec!["OpenSSL 3.1.4".to_owned()];
        let mut rep = detect_native_oss(
            &syms,
            &strings,
            &["sha256".to_owned()],
            OssPolicy::Auto,
            Some(&cache),
        );
        let ssl = rep
            .detected_libraries
            .iter()
            .find(|l| l.id == "openssl_boringssl")
            .unwrap();
        assert_eq!(ssl.detected_version.as_deref(), Some("3.1.4"));
        assert_eq!(ssl.modified_items, vec!["EVP_CustomBackdoorSign"]);

        let copied = graft_from_oss_cache(&out, &cache, &mut rep).unwrap();
        assert_eq!(copied.len(), 1);
        assert!(out.join("third_party/openssl_boringssl/evp.h").is_file());
    }

    #[test]
    fn custom_catalog_opencv_admob_strip_noop_shim_and_fetch_manifest() {
        assert!(CATALOG.len() >= 120, "catalog size {} < 120", CATALOG.len());
        let descs = vec![
            "Lcom/demo/MainActivity;".to_owned(),
            "Lcom/google/android/gms/ads/MobileAds;".to_owned(),
            "Lorg/opencv/core/Mat;".to_owned(),
            "Lcom/internal/corp/ProprietarySdk;".to_owned(),
        ];
        let mut rep = detect_jvm_oss(&descs, &[], &[], Some("com.demo"), OssPolicy::Auto, None);
        assert!(
            rep.detected_libraries
                .iter()
                .any(|l| l.id == "google_admob")
        );
        assert!(
            rep.detected_libraries
                .iter()
                .any(|l| l.id == "opencv_android")
        );

        let custom = vec![CustomCatalogEntry {
            id: "corp_sdk".into(),
            display_name: "Internal Corp SDK".into(),
            ecosystem: OssEcosystem::MavenGradle,
            package_coord: "com.internal.corp:sdk:2.1.0".into(),
            category: "proprietary".into(),
            prefixes: vec!["com.internal.corp.".into()],
            native_stems: vec![],
            version_markers: vec![],
            crypto_expected: false,
        }];
        let crep = detect_custom_catalog_oss(&custom, &descs, OssPolicy::Auto, None);
        rep = merge_oss_reports(OssPolicy::Auto, vec!["com.demo.".into()], vec![rep, crep]);
        assert!(rep.detected_libraries.iter().any(|l| l.id == "corp_sdk"));

        let dir = create_scoped_temp_dir("oss_strip_fetch_test").unwrap();
        let and_dir = dir.path().join("android");
        fs::create_dir_all(&and_dir).unwrap();
        fs::write(
            and_dir.join("AndroidManifest.xml"),
            "<manifest><application>\n  <activity android:name=\"com.google.android.gms.ads.AdActivity\" />\n  <activity android:name=\"com.demo.MainActivity\" />\n</application></manifest>\n",
        )
        .unwrap();

        let strip_rep =
            apply_oss_strip_and_emit_shims(dir.path(), &mut rep, &["admob,opencv".into()]).unwrap();
        assert_eq!(
            strip_rep.stripped_ids,
            vec!["google_admob", "opencv_android"]
        );
        assert_eq!(strip_rep.manifest_entries_removed, 1);
        assert!(!strip_rep.shim_files_emitted.is_empty());
        let cleaned_xml = fs::read_to_string(and_dir.join("AndroidManifest.xml")).unwrap();
        assert!(!cleaned_xml.contains("AdActivity"));
        assert!(cleaned_xml.contains("MainActivity"));

        emit_build_manifests(dir.path(), Some("com.demo"), "demo", &mut rep).unwrap();
        let gradle = fs::read_to_string(dir.path().join("build.gradle.kts")).unwrap();
        assert!(!gradle.contains("play-services-ads"));
        assert!(gradle.contains("com.internal.corp:sdk:2.1.0"));

        let fetch_rep = resolve_and_fetch_oss_packages(dir.path(), None, false).unwrap();
        assert!(fetch_rep.entries.iter().any(|e| e.id == "corp_sdk"));
        assert!(
            dir.path()
                .join("third_party/oss-fetch-manifest.json")
                .is_file()
        );
    }
}
