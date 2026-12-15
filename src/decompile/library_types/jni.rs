//! Android NDK JNI declarations (`JNIEnv`, `JavaVM`, `JNINativeMethod`),
//! written from the public Java Native Interface Specification (Chapters 2,
//! 4, and 5) under the 64-bit LP64 layout model.

use super::known::{FnSig, K, Layout, To, field, sig};
use crate::decompile::itanium_sig::ParamClass;

// --- Primitive and handle types ---------------------------------------------

pub const JBOOLEAN: K = K::U("jboolean", 1);
pub const JBYTE: K = K::S("jbyte", 1);
pub const JCHAR: K = K::U("jchar", 2);
pub const JSHORT: K = K::S("jshort", 2);
pub const JINT: K = K::S("jint", 4);
pub const JLONG: K = K::S("jlong", 8);
pub const JSIZE: K = K::S("jsize", 4);
pub const JFLOAT: K = K::F("jfloat", 4);
pub const JDOUBLE: K = K::F("jdouble", 8);
pub const JOBJECT_REF_TYPE: K = K::S("jobjectRefType", 4);

const CHAR: K = K::S("char", 1);
const CONST_CHAR_P: K = K::P("const char *", To::Type(&CHAR));
const CHAR_P: K = K::P("char *", To::Type(&CHAR));
const VOID_P: K = K::P("void *", To::Opaque(""));

pub const JOBJECT: K = K::P("jobject", To::Opaque("_jobject"));
pub const JCLASS: K = K::P("jclass", To::Opaque("_jobject"));
pub const JSTRING: K = K::P("jstring", To::Opaque("_jobject"));
pub const JTHROWABLE: K = K::P("jthrowable", To::Opaque("_jobject"));
pub const JWEAK: K = K::P("jweak", To::Opaque("_jobject"));
pub const JARRAY: K = K::P("jarray", To::Opaque("_jobject"));
pub const JOBJECT_ARRAY: K = K::P("jobjectArray", To::Opaque("_jobject"));
pub const JBOOLEAN_ARRAY: K = K::P("jbooleanArray", To::Opaque("_jobject"));
pub const JBYTE_ARRAY: K = K::P("jbyteArray", To::Opaque("_jobject"));
pub const JCHAR_ARRAY: K = K::P("jcharArray", To::Opaque("_jobject"));
pub const JSHORT_ARRAY: K = K::P("jshortArray", To::Opaque("_jobject"));
pub const JINT_ARRAY: K = K::P("jintArray", To::Opaque("_jobject"));
pub const JLONG_ARRAY: K = K::P("jlongArray", To::Opaque("_jobject"));
pub const JFLOAT_ARRAY: K = K::P("jfloatArray", To::Opaque("_jobject"));
pub const JDOUBLE_ARRAY: K = K::P("jdoubleArray", To::Opaque("_jobject"));
pub const JMETHOD_ID: K = K::P("jmethodID", To::Opaque("_jmethodID"));
pub const JFIELD_ID: K = K::P("jfieldID", To::Opaque("_jfieldID"));
const JVALUE_CP: K = K::P("const jvalue *", To::Opaque("_jvalue"));

const JBOOLEAN_P: K = K::P("jboolean *", To::Type(&JBOOLEAN));
const JBYTE_CP: K = K::P("const jbyte *", To::Type(&JBYTE));
const JBYTE_P: K = K::P("jbyte *", To::Type(&JBYTE));
const JCHAR_CP: K = K::P("const jchar *", To::Type(&JCHAR));
const JCHAR_P: K = K::P("jchar *", To::Type(&JCHAR));
const JSHORT_CP: K = K::P("const jshort *", To::Type(&JSHORT));
const JSHORT_P: K = K::P("jshort *", To::Type(&JSHORT));
const JINT_CP: K = K::P("const jint *", To::Type(&JINT));
const JINT_P: K = K::P("jint *", To::Type(&JINT));
const JLONG_CP: K = K::P("const jlong *", To::Type(&JLONG));
const JLONG_P: K = K::P("jlong *", To::Type(&JLONG));
const JFLOAT_CP: K = K::P("const jfloat *", To::Type(&JFLOAT));
const JFLOAT_P: K = K::P("jfloat *", To::Type(&JFLOAT));
const JDOUBLE_CP: K = K::P("const jdouble *", To::Type(&JDOUBLE));
const JDOUBLE_P: K = K::P("jdouble *", To::Type(&JDOUBLE));
const JBOOLEAN_CP: K = K::P("const jboolean *", To::Type(&JBOOLEAN));

macro_rules! p_jni_env {
    () => {
        K::P("JNIEnv *", To::Struct(&JNI_ENV))
    };
}
macro_rules! p_java_vm {
    () => {
        K::P("JavaVM *", To::Struct(&JAVA_VM))
    };
}
static JNI_ENV_PTR: K = p_jni_env!();
static JAVA_VM_PTR: K = p_java_vm!();
macro_rules! p_jni_env_out {
    () => {
        K::P("JNIEnv **", To::Type(&JNI_ENV_PTR))
    };
}
macro_rules! p_java_vm_out {
    () => {
        K::P("JavaVM **", To::Type(&JAVA_VM_PTR))
    };
}
const P_JNI_NATIVE_METHOD: K = K::P("const JNINativeMethod *", To::Struct(&JNI_NATIVE_METHOD));

pub static JNI_ENV: Layout = Layout {
    tag: "_JNIEnv",
    size: 8,
    fields: &[field(
        0,
        "functions",
        K::P(
            "const JNINativeInterface *",
            To::Struct(&JNI_NATIVE_INTERFACE),
        ),
    )],
};

pub static JAVA_VM: Layout = Layout {
    tag: "_JavaVM",
    size: 8,
    fields: &[field(
        0,
        "functions",
        K::P(
            "const JNIInvokeInterface *",
            To::Struct(&JNI_INVOKE_INTERFACE),
        ),
    )],
};

pub static JNI_NATIVE_METHOD: Layout = Layout {
    tag: "JNINativeMethod",
    size: 24,
    fields: &[
        field(0, "name", CONST_CHAR_P),
        field(8, "signature", CONST_CHAR_P),
        field(0x10, "fnPtr", VOID_P),
    ],
};

// --- JNINativeInterface function signatures (slots 4..=232) -----------------

static FN_GET_VERSION: FnSig = sig("GetVersion", Some(JINT), &[("env", p_jni_env!())]);
static FN_DEFINE_CLASS: FnSig = sig(
    "DefineClass",
    Some(JCLASS),
    &[
        ("env", p_jni_env!()),
        ("name", CONST_CHAR_P),
        ("loader", JOBJECT),
        ("buf", JBYTE_CP),
        ("bufLen", JSIZE),
    ],
);
static FN_FIND_CLASS: FnSig = sig(
    "FindClass",
    Some(JCLASS),
    &[("env", p_jni_env!()), ("name", CONST_CHAR_P)],
);
static FN_FROM_REFLECTED_METHOD: FnSig = sig(
    "FromReflectedMethod",
    Some(JMETHOD_ID),
    &[("env", p_jni_env!()), ("method", JOBJECT)],
);
static FN_FROM_REFLECTED_FIELD: FnSig = sig(
    "FromReflectedField",
    Some(JFIELD_ID),
    &[("env", p_jni_env!()), ("field", JOBJECT)],
);
static FN_TO_REFLECTED_METHOD: FnSig = sig(
    "ToReflectedMethod",
    Some(JOBJECT),
    &[
        ("env", p_jni_env!()),
        ("cls", JCLASS),
        ("methodID", JMETHOD_ID),
        ("isStatic", JBOOLEAN),
    ],
);
static FN_GET_SUPERCLASS: FnSig = sig(
    "GetSuperclass",
    Some(JCLASS),
    &[("env", p_jni_env!()), ("clazz", JCLASS)],
);
static FN_IS_ASSIGNABLE_FROM: FnSig = sig(
    "IsAssignableFrom",
    Some(JBOOLEAN),
    &[
        ("env", p_jni_env!()),
        ("clazz1", JCLASS),
        ("clazz2", JCLASS),
    ],
);
static FN_TO_REFLECTED_FIELD: FnSig = sig(
    "ToReflectedField",
    Some(JOBJECT),
    &[
        ("env", p_jni_env!()),
        ("cls", JCLASS),
        ("fieldID", JFIELD_ID),
        ("isStatic", JBOOLEAN),
    ],
);
static FN_THROW: FnSig = sig(
    "Throw",
    Some(JINT),
    &[("env", p_jni_env!()), ("obj", JTHROWABLE)],
);
static FN_THROW_NEW: FnSig = sig(
    "ThrowNew",
    Some(JINT),
    &[
        ("env", p_jni_env!()),
        ("clazz", JCLASS),
        ("message", CONST_CHAR_P),
    ],
);
static FN_EXCEPTION_OCCURRED: FnSig = sig(
    "ExceptionOccurred",
    Some(JTHROWABLE),
    &[("env", p_jni_env!())],
);
static FN_EXCEPTION_DESCRIBE: FnSig = sig("ExceptionDescribe", None, &[("env", p_jni_env!())]);
static FN_EXCEPTION_CLEAR: FnSig = sig("ExceptionClear", None, &[("env", p_jni_env!())]);
static FN_FATAL_ERROR: FnSig = sig(
    "FatalError",
    None,
    &[("env", p_jni_env!()), ("msg", CONST_CHAR_P)],
);
static FN_PUSH_LOCAL_FRAME: FnSig = sig(
    "PushLocalFrame",
    Some(JINT),
    &[("env", p_jni_env!()), ("capacity", JINT)],
);
static FN_POP_LOCAL_FRAME: FnSig = sig(
    "PopLocalFrame",
    Some(JOBJECT),
    &[("env", p_jni_env!()), ("result", JOBJECT)],
);
static FN_NEW_GLOBAL_REF: FnSig = sig(
    "NewGlobalRef",
    Some(JOBJECT),
    &[("env", p_jni_env!()), ("globalRef", JOBJECT)],
);
static FN_DELETE_GLOBAL_REF: FnSig = sig(
    "DeleteGlobalRef",
    None,
    &[("env", p_jni_env!()), ("globalRef", JOBJECT)],
);
static FN_DELETE_LOCAL_REF: FnSig = sig(
    "DeleteLocalRef",
    None,
    &[("env", p_jni_env!()), ("localRef", JOBJECT)],
);
static FN_IS_SAME_OBJECT: FnSig = sig(
    "IsSameObject",
    Some(JBOOLEAN),
    &[("env", p_jni_env!()), ("ref1", JOBJECT), ("ref2", JOBJECT)],
);
static FN_NEW_LOCAL_REF: FnSig = sig(
    "NewLocalRef",
    Some(JOBJECT),
    &[("env", p_jni_env!()), ("ref", JOBJECT)],
);
static FN_ENSURE_LOCAL_CAPACITY: FnSig = sig(
    "EnsureLocalCapacity",
    Some(JINT),
    &[("env", p_jni_env!()), ("capacity", JINT)],
);
static FN_ALLOC_OBJECT: FnSig = sig(
    "AllocObject",
    Some(JOBJECT),
    &[("env", p_jni_env!()), ("clazz", JCLASS)],
);
static FN_NEW_OBJECT: FnSig = FnSig {
    name: "NewObject",
    ret: Some(JOBJECT),
    params: &[
        ("env", p_jni_env!()),
        ("clazz", JCLASS),
        ("methodID", JMETHOD_ID),
    ],
    variadic: true,
};
static FN_NEW_OBJECT_V: FnSig = sig(
    "NewObjectV",
    Some(JOBJECT),
    &[
        ("env", p_jni_env!()),
        ("clazz", JCLASS),
        ("methodID", JMETHOD_ID),
        ("args", VOID_P),
    ],
);
static FN_NEW_OBJECT_A: FnSig = sig(
    "NewObjectA",
    Some(JOBJECT),
    &[
        ("env", p_jni_env!()),
        ("clazz", JCLASS),
        ("methodID", JMETHOD_ID),
        ("args", JVALUE_CP),
    ],
);
static FN_GET_OBJECT_CLASS: FnSig = sig(
    "GetObjectClass",
    Some(JCLASS),
    &[("env", p_jni_env!()), ("obj", JOBJECT)],
);
static FN_IS_INSTANCE_OF: FnSig = sig(
    "IsInstanceOf",
    Some(JBOOLEAN),
    &[("env", p_jni_env!()), ("obj", JOBJECT), ("clazz", JCLASS)],
);
static FN_GET_METHOD_ID: FnSig = sig(
    "GetMethodID",
    Some(JMETHOD_ID),
    &[
        ("env", p_jni_env!()),
        ("clazz", JCLASS),
        ("name", CONST_CHAR_P),
        ("sig", CONST_CHAR_P),
    ],
);

macro_rules! call_method_triple {
    ($v:ident, $vv:ident, $va:ident, $n:literal, $nv:literal, $na:literal, $ret:expr) => {
        static $v: FnSig = FnSig {
            name: $n,
            ret: $ret,
            params: &[
                ("env", p_jni_env!()),
                ("obj", JOBJECT),
                ("methodID", JMETHOD_ID),
            ],
            variadic: true,
        };
        static $vv: FnSig = sig(
            $nv,
            $ret,
            &[
                ("env", p_jni_env!()),
                ("obj", JOBJECT),
                ("methodID", JMETHOD_ID),
                ("args", VOID_P),
            ],
        );
        static $va: FnSig = sig(
            $na,
            $ret,
            &[
                ("env", p_jni_env!()),
                ("obj", JOBJECT),
                ("methodID", JMETHOD_ID),
                ("args", JVALUE_CP),
            ],
        );
    };
}

macro_rules! call_nonvirtual_triple {
    ($v:ident, $vv:ident, $va:ident, $n:literal, $nv:literal, $na:literal, $ret:expr) => {
        static $v: FnSig = FnSig {
            name: $n,
            ret: $ret,
            params: &[
                ("env", p_jni_env!()),
                ("obj", JOBJECT),
                ("clazz", JCLASS),
                ("methodID", JMETHOD_ID),
            ],
            variadic: true,
        };
        static $vv: FnSig = sig(
            $nv,
            $ret,
            &[
                ("env", p_jni_env!()),
                ("obj", JOBJECT),
                ("clazz", JCLASS),
                ("methodID", JMETHOD_ID),
                ("args", VOID_P),
            ],
        );
        static $va: FnSig = sig(
            $na,
            $ret,
            &[
                ("env", p_jni_env!()),
                ("obj", JOBJECT),
                ("clazz", JCLASS),
                ("methodID", JMETHOD_ID),
                ("args", JVALUE_CP),
            ],
        );
    };
}

macro_rules! call_static_triple {
    ($v:ident, $vv:ident, $va:ident, $n:literal, $nv:literal, $na:literal, $ret:expr) => {
        static $v: FnSig = FnSig {
            name: $n,
            ret: $ret,
            params: &[
                ("env", p_jni_env!()),
                ("clazz", JCLASS),
                ("methodID", JMETHOD_ID),
            ],
            variadic: true,
        };
        static $vv: FnSig = sig(
            $nv,
            $ret,
            &[
                ("env", p_jni_env!()),
                ("clazz", JCLASS),
                ("methodID", JMETHOD_ID),
                ("args", VOID_P),
            ],
        );
        static $va: FnSig = sig(
            $na,
            $ret,
            &[
                ("env", p_jni_env!()),
                ("clazz", JCLASS),
                ("methodID", JMETHOD_ID),
                ("args", JVALUE_CP),
            ],
        );
    };
}

call_method_triple!(
    FN_CALL_OBJECT_METHOD,
    FN_CALL_OBJECT_METHOD_V,
    FN_CALL_OBJECT_METHOD_A,
    "CallObjectMethod",
    "CallObjectMethodV",
    "CallObjectMethodA",
    Some(JOBJECT)
);
call_method_triple!(
    FN_CALL_BOOLEAN_METHOD,
    FN_CALL_BOOLEAN_METHOD_V,
    FN_CALL_BOOLEAN_METHOD_A,
    "CallBooleanMethod",
    "CallBooleanMethodV",
    "CallBooleanMethodA",
    Some(JBOOLEAN)
);
call_method_triple!(
    FN_CALL_BYTE_METHOD,
    FN_CALL_BYTE_METHOD_V,
    FN_CALL_BYTE_METHOD_A,
    "CallByteMethod",
    "CallByteMethodV",
    "CallByteMethodA",
    Some(JBYTE)
);
call_method_triple!(
    FN_CALL_CHAR_METHOD,
    FN_CALL_CHAR_METHOD_V,
    FN_CALL_CHAR_METHOD_A,
    "CallCharMethod",
    "CallCharMethodV",
    "CallCharMethodA",
    Some(JCHAR)
);
call_method_triple!(
    FN_CALL_SHORT_METHOD,
    FN_CALL_SHORT_METHOD_V,
    FN_CALL_SHORT_METHOD_A,
    "CallShortMethod",
    "CallShortMethodV",
    "CallShortMethodA",
    Some(JSHORT)
);
call_method_triple!(
    FN_CALL_INT_METHOD,
    FN_CALL_INT_METHOD_V,
    FN_CALL_INT_METHOD_A,
    "CallIntMethod",
    "CallIntMethodV",
    "CallIntMethodA",
    Some(JINT)
);
call_method_triple!(
    FN_CALL_LONG_METHOD,
    FN_CALL_LONG_METHOD_V,
    FN_CALL_LONG_METHOD_A,
    "CallLongMethod",
    "CallLongMethodV",
    "CallLongMethodA",
    Some(JLONG)
);
call_method_triple!(
    FN_CALL_FLOAT_METHOD,
    FN_CALL_FLOAT_METHOD_V,
    FN_CALL_FLOAT_METHOD_A,
    "CallFloatMethod",
    "CallFloatMethodV",
    "CallFloatMethodA",
    Some(JFLOAT)
);
call_method_triple!(
    FN_CALL_DOUBLE_METHOD,
    FN_CALL_DOUBLE_METHOD_V,
    FN_CALL_DOUBLE_METHOD_A,
    "CallDoubleMethod",
    "CallDoubleMethodV",
    "CallDoubleMethodA",
    Some(JDOUBLE)
);
call_method_triple!(
    FN_CALL_VOID_METHOD,
    FN_CALL_VOID_METHOD_V,
    FN_CALL_VOID_METHOD_A,
    "CallVoidMethod",
    "CallVoidMethodV",
    "CallVoidMethodA",
    None
);

call_nonvirtual_triple!(
    FN_CALL_NONVIRTUAL_OBJECT_METHOD,
    FN_CALL_NONVIRTUAL_OBJECT_METHOD_V,
    FN_CALL_NONVIRTUAL_OBJECT_METHOD_A,
    "CallNonvirtualObjectMethod",
    "CallNonvirtualObjectMethodV",
    "CallNonvirtualObjectMethodA",
    Some(JOBJECT)
);
call_nonvirtual_triple!(
    FN_CALL_NONVIRTUAL_BOOLEAN_METHOD,
    FN_CALL_NONVIRTUAL_BOOLEAN_METHOD_V,
    FN_CALL_NONVIRTUAL_BOOLEAN_METHOD_A,
    "CallNonvirtualBooleanMethod",
    "CallNonvirtualBooleanMethodV",
    "CallNonvirtualBooleanMethodA",
    Some(JBOOLEAN)
);
call_nonvirtual_triple!(
    FN_CALL_NONVIRTUAL_BYTE_METHOD,
    FN_CALL_NONVIRTUAL_BYTE_METHOD_V,
    FN_CALL_NONVIRTUAL_BYTE_METHOD_A,
    "CallNonvirtualByteMethod",
    "CallNonvirtualByteMethodV",
    "CallNonvirtualByteMethodA",
    Some(JBYTE)
);
call_nonvirtual_triple!(
    FN_CALL_NONVIRTUAL_CHAR_METHOD,
    FN_CALL_NONVIRTUAL_CHAR_METHOD_V,
    FN_CALL_NONVIRTUAL_CHAR_METHOD_A,
    "CallNonvirtualCharMethod",
    "CallNonvirtualCharMethodV",
    "CallNonvirtualCharMethodA",
    Some(JCHAR)
);
call_nonvirtual_triple!(
    FN_CALL_NONVIRTUAL_SHORT_METHOD,
    FN_CALL_NONVIRTUAL_SHORT_METHOD_V,
    FN_CALL_NONVIRTUAL_SHORT_METHOD_A,
    "CallNonvirtualShortMethod",
    "CallNonvirtualShortMethodV",
    "CallNonvirtualShortMethodA",
    Some(JSHORT)
);
call_nonvirtual_triple!(
    FN_CALL_NONVIRTUAL_INT_METHOD,
    FN_CALL_NONVIRTUAL_INT_METHOD_V,
    FN_CALL_NONVIRTUAL_INT_METHOD_A,
    "CallNonvirtualIntMethod",
    "CallNonvirtualIntMethodV",
    "CallNonvirtualIntMethodA",
    Some(JINT)
);
call_nonvirtual_triple!(
    FN_CALL_NONVIRTUAL_LONG_METHOD,
    FN_CALL_NONVIRTUAL_LONG_METHOD_V,
    FN_CALL_NONVIRTUAL_LONG_METHOD_A,
    "CallNonvirtualLongMethod",
    "CallNonvirtualLongMethodV",
    "CallNonvirtualLongMethodA",
    Some(JLONG)
);
call_nonvirtual_triple!(
    FN_CALL_NONVIRTUAL_FLOAT_METHOD,
    FN_CALL_NONVIRTUAL_FLOAT_METHOD_V,
    FN_CALL_NONVIRTUAL_FLOAT_METHOD_A,
    "CallNonvirtualFloatMethod",
    "CallNonvirtualFloatMethodV",
    "CallNonvirtualFloatMethodA",
    Some(JFLOAT)
);
call_nonvirtual_triple!(
    FN_CALL_NONVIRTUAL_DOUBLE_METHOD,
    FN_CALL_NONVIRTUAL_DOUBLE_METHOD_V,
    FN_CALL_NONVIRTUAL_DOUBLE_METHOD_A,
    "CallNonvirtualDoubleMethod",
    "CallNonvirtualDoubleMethodV",
    "CallNonvirtualDoubleMethodA",
    Some(JDOUBLE)
);
call_nonvirtual_triple!(
    FN_CALL_NONVIRTUAL_VOID_METHOD,
    FN_CALL_NONVIRTUAL_VOID_METHOD_V,
    FN_CALL_NONVIRTUAL_VOID_METHOD_A,
    "CallNonvirtualVoidMethod",
    "CallNonvirtualVoidMethodV",
    "CallNonvirtualVoidMethodA",
    None
);

static FN_GET_FIELD_ID: FnSig = sig(
    "GetFieldID",
    Some(JFIELD_ID),
    &[
        ("env", p_jni_env!()),
        ("clazz", JCLASS),
        ("name", CONST_CHAR_P),
        ("sig", CONST_CHAR_P),
    ],
);

macro_rules! field_accessors {
    ($get:ident, $set:ident, $gn:literal, $sn:literal, $ty:expr) => {
        static $get: FnSig = sig(
            $gn,
            Some($ty),
            &[
                ("env", p_jni_env!()),
                ("obj", JOBJECT),
                ("fieldID", JFIELD_ID),
            ],
        );
        static $set: FnSig = sig(
            $sn,
            None,
            &[
                ("env", p_jni_env!()),
                ("obj", JOBJECT),
                ("fieldID", JFIELD_ID),
                ("value", $ty),
            ],
        );
    };
}

field_accessors!(
    FN_GET_OBJECT_FIELD,
    FN_SET_OBJECT_FIELD,
    "GetObjectField",
    "SetObjectField",
    JOBJECT
);
field_accessors!(
    FN_GET_BOOLEAN_FIELD,
    FN_SET_BOOLEAN_FIELD,
    "GetBooleanField",
    "SetBooleanField",
    JBOOLEAN
);
field_accessors!(
    FN_GET_BYTE_FIELD,
    FN_SET_BYTE_FIELD,
    "GetByteField",
    "SetByteField",
    JBYTE
);
field_accessors!(
    FN_GET_CHAR_FIELD,
    FN_SET_CHAR_FIELD,
    "GetCharField",
    "SetCharField",
    JCHAR
);
field_accessors!(
    FN_GET_SHORT_FIELD,
    FN_SET_SHORT_FIELD,
    "GetShortField",
    "SetShortField",
    JSHORT
);
field_accessors!(
    FN_GET_INT_FIELD,
    FN_SET_INT_FIELD,
    "GetIntField",
    "SetIntField",
    JINT
);
field_accessors!(
    FN_GET_LONG_FIELD,
    FN_SET_LONG_FIELD,
    "GetLongField",
    "SetLongField",
    JLONG
);
field_accessors!(
    FN_GET_FLOAT_FIELD,
    FN_SET_FLOAT_FIELD,
    "GetFloatField",
    "SetFloatField",
    JFLOAT
);
field_accessors!(
    FN_GET_DOUBLE_FIELD,
    FN_SET_DOUBLE_FIELD,
    "GetDoubleField",
    "SetDoubleField",
    JDOUBLE
);

static FN_GET_STATIC_METHOD_ID: FnSig = sig(
    "GetStaticMethodID",
    Some(JMETHOD_ID),
    &[
        ("env", p_jni_env!()),
        ("clazz", JCLASS),
        ("name", CONST_CHAR_P),
        ("sig", CONST_CHAR_P),
    ],
);

call_static_triple!(
    FN_CALL_STATIC_OBJECT_METHOD,
    FN_CALL_STATIC_OBJECT_METHOD_V,
    FN_CALL_STATIC_OBJECT_METHOD_A,
    "CallStaticObjectMethod",
    "CallStaticObjectMethodV",
    "CallStaticObjectMethodA",
    Some(JOBJECT)
);
call_static_triple!(
    FN_CALL_STATIC_BOOLEAN_METHOD,
    FN_CALL_STATIC_BOOLEAN_METHOD_V,
    FN_CALL_STATIC_BOOLEAN_METHOD_A,
    "CallStaticBooleanMethod",
    "CallStaticBooleanMethodV",
    "CallStaticBooleanMethodA",
    Some(JBOOLEAN)
);
call_static_triple!(
    FN_CALL_STATIC_BYTE_METHOD,
    FN_CALL_STATIC_BYTE_METHOD_V,
    FN_CALL_STATIC_BYTE_METHOD_A,
    "CallStaticByteMethod",
    "CallStaticByteMethodV",
    "CallStaticByteMethodA",
    Some(JBYTE)
);
call_static_triple!(
    FN_CALL_STATIC_CHAR_METHOD,
    FN_CALL_STATIC_CHAR_METHOD_V,
    FN_CALL_STATIC_CHAR_METHOD_A,
    "CallStaticCharMethod",
    "CallStaticCharMethodV",
    "CallStaticCharMethodA",
    Some(JCHAR)
);
call_static_triple!(
    FN_CALL_STATIC_SHORT_METHOD,
    FN_CALL_STATIC_SHORT_METHOD_V,
    FN_CALL_STATIC_SHORT_METHOD_A,
    "CallStaticShortMethod",
    "CallStaticShortMethodV",
    "CallStaticShortMethodA",
    Some(JSHORT)
);
call_static_triple!(
    FN_CALL_STATIC_INT_METHOD,
    FN_CALL_STATIC_INT_METHOD_V,
    FN_CALL_STATIC_INT_METHOD_A,
    "CallStaticIntMethod",
    "CallStaticIntMethodV",
    "CallStaticIntMethodA",
    Some(JINT)
);
call_static_triple!(
    FN_CALL_STATIC_LONG_METHOD,
    FN_CALL_STATIC_LONG_METHOD_V,
    FN_CALL_STATIC_LONG_METHOD_A,
    "CallStaticLongMethod",
    "CallStaticLongMethodV",
    "CallStaticLongMethodA",
    Some(JLONG)
);
call_static_triple!(
    FN_CALL_STATIC_FLOAT_METHOD,
    FN_CALL_STATIC_FLOAT_METHOD_V,
    FN_CALL_STATIC_FLOAT_METHOD_A,
    "CallStaticFloatMethod",
    "CallStaticFloatMethodV",
    "CallStaticFloatMethodA",
    Some(JFLOAT)
);
call_static_triple!(
    FN_CALL_STATIC_DOUBLE_METHOD,
    FN_CALL_STATIC_DOUBLE_METHOD_V,
    FN_CALL_STATIC_DOUBLE_METHOD_A,
    "CallStaticDoubleMethod",
    "CallStaticDoubleMethodV",
    "CallStaticDoubleMethodA",
    Some(JDOUBLE)
);
call_static_triple!(
    FN_CALL_STATIC_VOID_METHOD,
    FN_CALL_STATIC_VOID_METHOD_V,
    FN_CALL_STATIC_VOID_METHOD_A,
    "CallStaticVoidMethod",
    "CallStaticVoidMethodV",
    "CallStaticVoidMethodA",
    None
);

static FN_GET_STATIC_FIELD_ID: FnSig = sig(
    "GetStaticFieldID",
    Some(JFIELD_ID),
    &[
        ("env", p_jni_env!()),
        ("clazz", JCLASS),
        ("name", CONST_CHAR_P),
        ("sig", CONST_CHAR_P),
    ],
);

macro_rules! static_field_accessors {
    ($get:ident, $set:ident, $gn:literal, $sn:literal, $ty:expr) => {
        static $get: FnSig = sig(
            $gn,
            Some($ty),
            &[
                ("env", p_jni_env!()),
                ("clazz", JCLASS),
                ("fieldID", JFIELD_ID),
            ],
        );
        static $set: FnSig = sig(
            $sn,
            None,
            &[
                ("env", p_jni_env!()),
                ("clazz", JCLASS),
                ("fieldID", JFIELD_ID),
                ("value", $ty),
            ],
        );
    };
}

static_field_accessors!(
    FN_GET_STATIC_OBJECT_FIELD,
    FN_SET_STATIC_OBJECT_FIELD,
    "GetStaticObjectField",
    "SetStaticObjectField",
    JOBJECT
);
static_field_accessors!(
    FN_GET_STATIC_BOOLEAN_FIELD,
    FN_SET_STATIC_BOOLEAN_FIELD,
    "GetStaticBooleanField",
    "SetStaticBooleanField",
    JBOOLEAN
);
static_field_accessors!(
    FN_GET_STATIC_BYTE_FIELD,
    FN_SET_STATIC_BYTE_FIELD,
    "GetStaticByteField",
    "SetStaticByteField",
    JBYTE
);
static_field_accessors!(
    FN_GET_STATIC_CHAR_FIELD,
    FN_SET_STATIC_CHAR_FIELD,
    "GetStaticCharField",
    "SetStaticCharField",
    JCHAR
);
static_field_accessors!(
    FN_GET_STATIC_SHORT_FIELD,
    FN_SET_STATIC_SHORT_FIELD,
    "GetStaticShortField",
    "SetStaticShortField",
    JSHORT
);
static_field_accessors!(
    FN_GET_STATIC_INT_FIELD,
    FN_SET_STATIC_INT_FIELD,
    "GetStaticIntField",
    "SetStaticIntField",
    JINT
);
static_field_accessors!(
    FN_GET_STATIC_LONG_FIELD,
    FN_SET_STATIC_LONG_FIELD,
    "GetStaticLongField",
    "SetStaticLongField",
    JLONG
);
static_field_accessors!(
    FN_GET_STATIC_FLOAT_FIELD,
    FN_SET_STATIC_FLOAT_FIELD,
    "GetStaticFloatField",
    "SetStaticFloatField",
    JFLOAT
);
static_field_accessors!(
    FN_GET_STATIC_DOUBLE_FIELD,
    FN_SET_STATIC_DOUBLE_FIELD,
    "GetStaticDoubleField",
    "SetStaticDoubleField",
    JDOUBLE
);

static FN_NEW_STRING: FnSig = sig(
    "NewString",
    Some(JSTRING),
    &[("env", p_jni_env!()), ("unicode", JCHAR_CP), ("len", JSIZE)],
);
static FN_GET_STRING_LENGTH: FnSig = sig(
    "GetStringLength",
    Some(JSIZE),
    &[("env", p_jni_env!()), ("str", JSTRING)],
);
static FN_GET_STRING_CHARS: FnSig = sig(
    "GetStringChars",
    Some(JCHAR_CP),
    &[
        ("env", p_jni_env!()),
        ("str", JSTRING),
        ("isCopy", JBOOLEAN_P),
    ],
);
static FN_RELEASE_STRING_CHARS: FnSig = sig(
    "ReleaseStringChars",
    None,
    &[("env", p_jni_env!()), ("str", JSTRING), ("chars", JCHAR_CP)],
);
static FN_NEW_STRING_UTF: FnSig = sig(
    "NewStringUTF",
    Some(JSTRING),
    &[("env", p_jni_env!()), ("utf", CONST_CHAR_P)],
);
static FN_GET_STRING_UTF_LENGTH: FnSig = sig(
    "GetStringUTFLength",
    Some(JSIZE),
    &[("env", p_jni_env!()), ("str", JSTRING)],
);
static FN_GET_STRING_UTF_CHARS: FnSig = sig(
    "GetStringUTFChars",
    Some(CONST_CHAR_P),
    &[
        ("env", p_jni_env!()),
        ("str", JSTRING),
        ("isCopy", JBOOLEAN_P),
    ],
);
static FN_RELEASE_STRING_UTF_CHARS: FnSig = sig(
    "ReleaseStringUTFChars",
    None,
    &[
        ("env", p_jni_env!()),
        ("str", JSTRING),
        ("chars", CONST_CHAR_P),
    ],
);
static FN_GET_ARRAY_LENGTH: FnSig = sig(
    "GetArrayLength",
    Some(JSIZE),
    &[("env", p_jni_env!()), ("array", JARRAY)],
);
static FN_NEW_OBJECT_ARRAY: FnSig = sig(
    "NewObjectArray",
    Some(JOBJECT_ARRAY),
    &[
        ("env", p_jni_env!()),
        ("len", JSIZE),
        ("clazz", JCLASS),
        ("init", JOBJECT),
    ],
);
static FN_GET_OBJECT_ARRAY_ELEMENT: FnSig = sig(
    "GetObjectArrayElement",
    Some(JOBJECT),
    &[
        ("env", p_jni_env!()),
        ("array", JOBJECT_ARRAY),
        ("index", JSIZE),
    ],
);
static FN_SET_OBJECT_ARRAY_ELEMENT: FnSig = sig(
    "SetObjectArrayElement",
    None,
    &[
        ("env", p_jni_env!()),
        ("array", JOBJECT_ARRAY),
        ("index", JSIZE),
        ("val", JOBJECT),
    ],
);

macro_rules! prim_array_sigs {
    ($new:ident, $get_e:ident, $rel_e:ident, $get_r:ident, $set_r:ident,
     $new_n:literal, $get_en:literal, $rel_en:literal, $get_rn:literal, $set_rn:literal,
     $arr:expr, $ptr:expr, $cptr:expr) => {
        static $new: FnSig = sig($new_n, Some($arr), &[("env", p_jni_env!()), ("len", JSIZE)]);
        static $get_e: FnSig = sig(
            $get_en,
            Some($ptr),
            &[
                ("env", p_jni_env!()),
                ("array", $arr),
                ("isCopy", JBOOLEAN_P),
            ],
        );
        static $rel_e: FnSig = sig(
            $rel_en,
            None,
            &[
                ("env", p_jni_env!()),
                ("array", $arr),
                ("elems", $ptr),
                ("mode", JINT),
            ],
        );
        static $get_r: FnSig = sig(
            $get_rn,
            None,
            &[
                ("env", p_jni_env!()),
                ("array", $arr),
                ("start", JSIZE),
                ("len", JSIZE),
                ("buf", $ptr),
            ],
        );
        static $set_r: FnSig = sig(
            $set_rn,
            None,
            &[
                ("env", p_jni_env!()),
                ("array", $arr),
                ("start", JSIZE),
                ("len", JSIZE),
                ("buf", $cptr),
            ],
        );
    };
}

prim_array_sigs!(
    FN_NEW_BOOLEAN_ARRAY,
    FN_GET_BOOLEAN_ARRAY_ELEMENTS,
    FN_RELEASE_BOOLEAN_ARRAY_ELEMENTS,
    FN_GET_BOOLEAN_ARRAY_REGION,
    FN_SET_BOOLEAN_ARRAY_REGION,
    "NewBooleanArray",
    "GetBooleanArrayElements",
    "ReleaseBooleanArrayElements",
    "GetBooleanArrayRegion",
    "SetBooleanArrayRegion",
    JBOOLEAN_ARRAY,
    JBOOLEAN_P,
    JBOOLEAN_CP
);
prim_array_sigs!(
    FN_NEW_BYTE_ARRAY,
    FN_GET_BYTE_ARRAY_ELEMENTS,
    FN_RELEASE_BYTE_ARRAY_ELEMENTS,
    FN_GET_BYTE_ARRAY_REGION,
    FN_SET_BYTE_ARRAY_REGION,
    "NewByteArray",
    "GetByteArrayElements",
    "ReleaseByteArrayElements",
    "GetByteArrayRegion",
    "SetByteArrayRegion",
    JBYTE_ARRAY,
    JBYTE_P,
    JBYTE_CP
);
prim_array_sigs!(
    FN_NEW_CHAR_ARRAY,
    FN_GET_CHAR_ARRAY_ELEMENTS,
    FN_RELEASE_CHAR_ARRAY_ELEMENTS,
    FN_GET_CHAR_ARRAY_REGION,
    FN_SET_CHAR_ARRAY_REGION,
    "NewCharArray",
    "GetCharArrayElements",
    "ReleaseCharArrayElements",
    "GetCharArrayRegion",
    "SetCharArrayRegion",
    JCHAR_ARRAY,
    JCHAR_P,
    JCHAR_CP
);
prim_array_sigs!(
    FN_NEW_SHORT_ARRAY,
    FN_GET_SHORT_ARRAY_ELEMENTS,
    FN_RELEASE_SHORT_ARRAY_ELEMENTS,
    FN_GET_SHORT_ARRAY_REGION,
    FN_SET_SHORT_ARRAY_REGION,
    "NewShortArray",
    "GetShortArrayElements",
    "ReleaseShortArrayElements",
    "GetShortArrayRegion",
    "SetShortArrayRegion",
    JSHORT_ARRAY,
    JSHORT_P,
    JSHORT_CP
);
prim_array_sigs!(
    FN_NEW_INT_ARRAY,
    FN_GET_INT_ARRAY_ELEMENTS,
    FN_RELEASE_INT_ARRAY_ELEMENTS,
    FN_GET_INT_ARRAY_REGION,
    FN_SET_INT_ARRAY_REGION,
    "NewIntArray",
    "GetIntArrayElements",
    "ReleaseIntArrayElements",
    "GetIntArrayRegion",
    "SetIntArrayRegion",
    JINT_ARRAY,
    JINT_P,
    JINT_CP
);
prim_array_sigs!(
    FN_NEW_LONG_ARRAY,
    FN_GET_LONG_ARRAY_ELEMENTS,
    FN_RELEASE_LONG_ARRAY_ELEMENTS,
    FN_GET_LONG_ARRAY_REGION,
    FN_SET_LONG_ARRAY_REGION,
    "NewLongArray",
    "GetLongArrayElements",
    "ReleaseLongArrayElements",
    "GetLongArrayRegion",
    "SetLongArrayRegion",
    JLONG_ARRAY,
    JLONG_P,
    JLONG_CP
);
prim_array_sigs!(
    FN_NEW_FLOAT_ARRAY,
    FN_GET_FLOAT_ARRAY_ELEMENTS,
    FN_RELEASE_FLOAT_ARRAY_ELEMENTS,
    FN_GET_FLOAT_ARRAY_REGION,
    FN_SET_FLOAT_ARRAY_REGION,
    "NewFloatArray",
    "GetFloatArrayElements",
    "ReleaseFloatArrayElements",
    "GetFloatArrayRegion",
    "SetFloatArrayRegion",
    JFLOAT_ARRAY,
    JFLOAT_P,
    JFLOAT_CP
);
prim_array_sigs!(
    FN_NEW_DOUBLE_ARRAY,
    FN_GET_DOUBLE_ARRAY_ELEMENTS,
    FN_RELEASE_DOUBLE_ARRAY_ELEMENTS,
    FN_GET_DOUBLE_ARRAY_REGION,
    FN_SET_DOUBLE_ARRAY_REGION,
    "NewDoubleArray",
    "GetDoubleArrayElements",
    "ReleaseDoubleArrayElements",
    "GetDoubleArrayRegion",
    "SetDoubleArrayRegion",
    JDOUBLE_ARRAY,
    JDOUBLE_P,
    JDOUBLE_CP
);

static FN_REGISTER_NATIVES: FnSig = sig(
    "RegisterNatives",
    Some(JINT),
    &[
        ("env", p_jni_env!()),
        ("clazz", JCLASS),
        ("methods", P_JNI_NATIVE_METHOD),
        ("nMethods", JINT),
    ],
);
static FN_UNREGISTER_NATIVES: FnSig = sig(
    "UnregisterNatives",
    Some(JINT),
    &[("env", p_jni_env!()), ("clazz", JCLASS)],
);
static FN_MONITOR_ENTER: FnSig = sig(
    "MonitorEnter",
    Some(JINT),
    &[("env", p_jni_env!()), ("obj", JOBJECT)],
);
static FN_MONITOR_EXIT: FnSig = sig(
    "MonitorExit",
    Some(JINT),
    &[("env", p_jni_env!()), ("obj", JOBJECT)],
);
static FN_GET_JAVA_VM: FnSig = sig(
    "GetJavaVM",
    Some(JINT),
    &[("env", p_jni_env!()), ("vm", p_java_vm_out!())],
);
static FN_GET_STRING_REGION: FnSig = sig(
    "GetStringRegion",
    None,
    &[
        ("env", p_jni_env!()),
        ("str", JSTRING),
        ("start", JSIZE),
        ("len", JSIZE),
        ("buf", JCHAR_P),
    ],
);
static FN_GET_STRING_UTF_REGION: FnSig = sig(
    "GetStringUTFRegion",
    None,
    &[
        ("env", p_jni_env!()),
        ("str", JSTRING),
        ("start", JSIZE),
        ("len", JSIZE),
        ("buf", CHAR_P),
    ],
);
static FN_GET_PRIMITIVE_ARRAY_CRITICAL: FnSig = sig(
    "GetPrimitiveArrayCritical",
    Some(VOID_P),
    &[
        ("env", p_jni_env!()),
        ("array", JARRAY),
        ("isCopy", JBOOLEAN_P),
    ],
);
static FN_RELEASE_PRIMITIVE_ARRAY_CRITICAL: FnSig = sig(
    "ReleasePrimitiveArrayCritical",
    None,
    &[
        ("env", p_jni_env!()),
        ("array", JARRAY),
        ("carray", VOID_P),
        ("mode", JINT),
    ],
);
static FN_GET_STRING_CRITICAL: FnSig = sig(
    "GetStringCritical",
    Some(JCHAR_CP),
    &[
        ("env", p_jni_env!()),
        ("string", JSTRING),
        ("isCopy", JBOOLEAN_P),
    ],
);
static FN_RELEASE_STRING_CRITICAL: FnSig = sig(
    "ReleaseStringCritical",
    None,
    &[
        ("env", p_jni_env!()),
        ("string", JSTRING),
        ("cstring", JCHAR_CP),
    ],
);
static FN_NEW_WEAK_GLOBAL_REF: FnSig = sig(
    "NewWeakGlobalRef",
    Some(JWEAK),
    &[("env", p_jni_env!()), ("obj", JOBJECT)],
);
static FN_DELETE_WEAK_GLOBAL_REF: FnSig = sig(
    "DeleteWeakGlobalRef",
    None,
    &[("env", p_jni_env!()), ("ref", JWEAK)],
);
static FN_EXCEPTION_CHECK: FnSig = sig("ExceptionCheck", Some(JBOOLEAN), &[("env", p_jni_env!())]);
static FN_NEW_DIRECT_BYTE_BUFFER: FnSig = sig(
    "NewDirectByteBuffer",
    Some(JOBJECT),
    &[
        ("env", p_jni_env!()),
        ("address", VOID_P),
        ("capacity", JLONG),
    ],
);
static FN_GET_DIRECT_BUFFER_ADDRESS: FnSig = sig(
    "GetDirectBufferAddress",
    Some(VOID_P),
    &[("env", p_jni_env!()), ("buf", JOBJECT)],
);
static FN_GET_DIRECT_BUFFER_CAPACITY: FnSig = sig(
    "GetDirectBufferCapacity",
    Some(JLONG),
    &[("env", p_jni_env!()), ("buf", JOBJECT)],
);
static FN_GET_OBJECT_REF_TYPE: FnSig = sig(
    "GetObjectRefType",
    Some(JOBJECT_REF_TYPE),
    &[("env", p_jni_env!()), ("obj", JOBJECT)],
);

macro_rules! fn_field {
    ($idx:expr, $name:literal, $tname:literal, $sig:expr) => {
        field(($idx) * 8, $name, K::P($tname, To::Fn(&$sig)))
    };
}

pub static JNI_NATIVE_INTERFACE: Layout = Layout {
    tag: "JNINativeInterface",
    size: 233 * 8,
    fields: &[
        field(0x00, "reserved0", VOID_P),
        field(0x08, "reserved1", VOID_P),
        field(0x10, "reserved2", VOID_P),
        field(0x18, "reserved3", VOID_P),
        fn_field!(4, "GetVersion", "JNI_GetVersion_t", FN_GET_VERSION),
        fn_field!(5, "DefineClass", "JNI_DefineClass_t", FN_DEFINE_CLASS),
        fn_field!(6, "FindClass", "JNI_FindClass_t", FN_FIND_CLASS),
        fn_field!(
            7,
            "FromReflectedMethod",
            "JNI_FromReflectedMethod_t",
            FN_FROM_REFLECTED_METHOD
        ),
        fn_field!(
            8,
            "FromReflectedField",
            "JNI_FromReflectedField_t",
            FN_FROM_REFLECTED_FIELD
        ),
        fn_field!(
            9,
            "ToReflectedMethod",
            "JNI_ToReflectedMethod_t",
            FN_TO_REFLECTED_METHOD
        ),
        fn_field!(
            10,
            "GetSuperclass",
            "JNI_GetSuperclass_t",
            FN_GET_SUPERCLASS
        ),
        fn_field!(
            11,
            "IsAssignableFrom",
            "JNI_IsAssignableFrom_t",
            FN_IS_ASSIGNABLE_FROM
        ),
        fn_field!(
            12,
            "ToReflectedField",
            "JNI_ToReflectedField_t",
            FN_TO_REFLECTED_FIELD
        ),
        fn_field!(13, "Throw", "JNI_Throw_t", FN_THROW),
        fn_field!(14, "ThrowNew", "JNI_ThrowNew_t", FN_THROW_NEW),
        fn_field!(
            15,
            "ExceptionOccurred",
            "JNI_ExceptionOccurred_t",
            FN_EXCEPTION_OCCURRED
        ),
        fn_field!(
            16,
            "ExceptionDescribe",
            "JNI_ExceptionDescribe_t",
            FN_EXCEPTION_DESCRIBE
        ),
        fn_field!(
            17,
            "ExceptionClear",
            "JNI_ExceptionClear_t",
            FN_EXCEPTION_CLEAR
        ),
        fn_field!(18, "FatalError", "JNI_FatalError_t", FN_FATAL_ERROR),
        fn_field!(
            19,
            "PushLocalFrame",
            "JNI_PushLocalFrame_t",
            FN_PUSH_LOCAL_FRAME
        ),
        fn_field!(
            20,
            "PopLocalFrame",
            "JNI_PopLocalFrame_t",
            FN_POP_LOCAL_FRAME
        ),
        fn_field!(21, "NewGlobalRef", "JNI_NewGlobalRef_t", FN_NEW_GLOBAL_REF),
        fn_field!(
            22,
            "DeleteGlobalRef",
            "JNI_DeleteGlobalRef_t",
            FN_DELETE_GLOBAL_REF
        ),
        fn_field!(
            23,
            "DeleteLocalRef",
            "JNI_DeleteLocalRef_t",
            FN_DELETE_LOCAL_REF
        ),
        fn_field!(24, "IsSameObject", "JNI_IsSameObject_t", FN_IS_SAME_OBJECT),
        fn_field!(25, "NewLocalRef", "JNI_NewLocalRef_t", FN_NEW_LOCAL_REF),
        fn_field!(
            26,
            "EnsureLocalCapacity",
            "JNI_EnsureLocalCapacity_t",
            FN_ENSURE_LOCAL_CAPACITY
        ),
        fn_field!(27, "AllocObject", "JNI_AllocObject_t", FN_ALLOC_OBJECT),
        fn_field!(28, "NewObject", "JNI_NewObject_t", FN_NEW_OBJECT),
        fn_field!(29, "NewObjectV", "JNI_NewObjectV_t", FN_NEW_OBJECT_V),
        fn_field!(30, "NewObjectA", "JNI_NewObjectA_t", FN_NEW_OBJECT_A),
        fn_field!(
            31,
            "GetObjectClass",
            "JNI_GetObjectClass_t",
            FN_GET_OBJECT_CLASS
        ),
        fn_field!(32, "IsInstanceOf", "JNI_IsInstanceOf_t", FN_IS_INSTANCE_OF),
        fn_field!(33, "GetMethodID", "JNI_GetMethodID_t", FN_GET_METHOD_ID),
        // 34..=63: Call<Type>Method{,V,A}
        fn_field!(
            34,
            "CallObjectMethod",
            "JNI_CallObjectMethod_t",
            FN_CALL_OBJECT_METHOD
        ),
        fn_field!(
            35,
            "CallObjectMethodV",
            "JNI_CallObjectMethodV_t",
            FN_CALL_OBJECT_METHOD_V
        ),
        fn_field!(
            36,
            "CallObjectMethodA",
            "JNI_CallObjectMethodA_t",
            FN_CALL_OBJECT_METHOD_A
        ),
        fn_field!(
            37,
            "CallBooleanMethod",
            "JNI_CallBooleanMethod_t",
            FN_CALL_BOOLEAN_METHOD
        ),
        fn_field!(
            38,
            "CallBooleanMethodV",
            "JNI_CallBooleanMethodV_t",
            FN_CALL_BOOLEAN_METHOD_V
        ),
        fn_field!(
            39,
            "CallBooleanMethodA",
            "JNI_CallBooleanMethodA_t",
            FN_CALL_BOOLEAN_METHOD_A
        ),
        fn_field!(
            40,
            "CallByteMethod",
            "JNI_CallByteMethod_t",
            FN_CALL_BYTE_METHOD
        ),
        fn_field!(
            41,
            "CallByteMethodV",
            "JNI_CallByteMethodV_t",
            FN_CALL_BYTE_METHOD_V
        ),
        fn_field!(
            42,
            "CallByteMethodA",
            "JNI_CallByteMethodA_t",
            FN_CALL_BYTE_METHOD_A
        ),
        fn_field!(
            43,
            "CallCharMethod",
            "JNI_CallCharMethod_t",
            FN_CALL_CHAR_METHOD
        ),
        fn_field!(
            44,
            "CallCharMethodV",
            "JNI_CallCharMethodV_t",
            FN_CALL_CHAR_METHOD_V
        ),
        fn_field!(
            45,
            "CallCharMethodA",
            "JNI_CallCharMethodA_t",
            FN_CALL_CHAR_METHOD_A
        ),
        fn_field!(
            46,
            "CallShortMethod",
            "JNI_CallShortMethod_t",
            FN_CALL_SHORT_METHOD
        ),
        fn_field!(
            47,
            "CallShortMethodV",
            "JNI_CallShortMethodV_t",
            FN_CALL_SHORT_METHOD_V
        ),
        fn_field!(
            48,
            "CallShortMethodA",
            "JNI_CallShortMethodA_t",
            FN_CALL_SHORT_METHOD_A
        ),
        fn_field!(
            49,
            "CallIntMethod",
            "JNI_CallIntMethod_t",
            FN_CALL_INT_METHOD
        ),
        fn_field!(
            50,
            "CallIntMethodV",
            "JNI_CallIntMethodV_t",
            FN_CALL_INT_METHOD_V
        ),
        fn_field!(
            51,
            "CallIntMethodA",
            "JNI_CallIntMethodA_t",
            FN_CALL_INT_METHOD_A
        ),
        fn_field!(
            52,
            "CallLongMethod",
            "JNI_CallLongMethod_t",
            FN_CALL_LONG_METHOD
        ),
        fn_field!(
            53,
            "CallLongMethodV",
            "JNI_CallLongMethodV_t",
            FN_CALL_LONG_METHOD_V
        ),
        fn_field!(
            54,
            "CallLongMethodA",
            "JNI_CallLongMethodA_t",
            FN_CALL_LONG_METHOD_A
        ),
        fn_field!(
            55,
            "CallFloatMethod",
            "JNI_CallFloatMethod_t",
            FN_CALL_FLOAT_METHOD
        ),
        fn_field!(
            56,
            "CallFloatMethodV",
            "JNI_CallFloatMethodV_t",
            FN_CALL_FLOAT_METHOD_V
        ),
        fn_field!(
            57,
            "CallFloatMethodA",
            "JNI_CallFloatMethodA_t",
            FN_CALL_FLOAT_METHOD_A
        ),
        fn_field!(
            58,
            "CallDoubleMethod",
            "JNI_CallDoubleMethod_t",
            FN_CALL_DOUBLE_METHOD
        ),
        fn_field!(
            59,
            "CallDoubleMethodV",
            "JNI_CallDoubleMethodV_t",
            FN_CALL_DOUBLE_METHOD_V
        ),
        fn_field!(
            60,
            "CallDoubleMethodA",
            "JNI_CallDoubleMethodA_t",
            FN_CALL_DOUBLE_METHOD_A
        ),
        fn_field!(
            61,
            "CallVoidMethod",
            "JNI_CallVoidMethod_t",
            FN_CALL_VOID_METHOD
        ),
        fn_field!(
            62,
            "CallVoidMethodV",
            "JNI_CallVoidMethodV_t",
            FN_CALL_VOID_METHOD_V
        ),
        fn_field!(
            63,
            "CallVoidMethodA",
            "JNI_CallVoidMethodA_t",
            FN_CALL_VOID_METHOD_A
        ),
        // 64..=93: CallNonvirtual<Type>Method{,V,A}
        fn_field!(
            64,
            "CallNonvirtualObjectMethod",
            "JNI_CallNonvirtualObjectMethod_t",
            FN_CALL_NONVIRTUAL_OBJECT_METHOD
        ),
        fn_field!(
            65,
            "CallNonvirtualObjectMethodV",
            "JNI_CallNonvirtualObjectMethodV_t",
            FN_CALL_NONVIRTUAL_OBJECT_METHOD_V
        ),
        fn_field!(
            66,
            "CallNonvirtualObjectMethodA",
            "JNI_CallNonvirtualObjectMethodA_t",
            FN_CALL_NONVIRTUAL_OBJECT_METHOD_A
        ),
        fn_field!(
            67,
            "CallNonvirtualBooleanMethod",
            "JNI_CallNonvirtualBooleanMethod_t",
            FN_CALL_NONVIRTUAL_BOOLEAN_METHOD
        ),
        fn_field!(
            68,
            "CallNonvirtualBooleanMethodV",
            "JNI_CallNonvirtualBooleanMethodV_t",
            FN_CALL_NONVIRTUAL_BOOLEAN_METHOD_V
        ),
        fn_field!(
            69,
            "CallNonvirtualBooleanMethodA",
            "JNI_CallNonvirtualBooleanMethodA_t",
            FN_CALL_NONVIRTUAL_BOOLEAN_METHOD_A
        ),
        fn_field!(
            70,
            "CallNonvirtualByteMethod",
            "JNI_CallNonvirtualByteMethod_t",
            FN_CALL_NONVIRTUAL_BYTE_METHOD
        ),
        fn_field!(
            71,
            "CallNonvirtualByteMethodV",
            "JNI_CallNonvirtualByteMethodV_t",
            FN_CALL_NONVIRTUAL_BYTE_METHOD_V
        ),
        fn_field!(
            72,
            "CallNonvirtualByteMethodA",
            "JNI_CallNonvirtualByteMethodA_t",
            FN_CALL_NONVIRTUAL_BYTE_METHOD_A
        ),
        fn_field!(
            73,
            "CallNonvirtualCharMethod",
            "JNI_CallNonvirtualCharMethod_t",
            FN_CALL_NONVIRTUAL_CHAR_METHOD
        ),
        fn_field!(
            74,
            "CallNonvirtualCharMethodV",
            "JNI_CallNonvirtualCharMethodV_t",
            FN_CALL_NONVIRTUAL_CHAR_METHOD_V
        ),
        fn_field!(
            75,
            "CallNonvirtualCharMethodA",
            "JNI_CallNonvirtualCharMethodA_t",
            FN_CALL_NONVIRTUAL_CHAR_METHOD_A
        ),
        fn_field!(
            76,
            "CallNonvirtualShortMethod",
            "JNI_CallNonvirtualShortMethod_t",
            FN_CALL_NONVIRTUAL_SHORT_METHOD
        ),
        fn_field!(
            77,
            "CallNonvirtualShortMethodV",
            "JNI_CallNonvirtualShortMethodV_t",
            FN_CALL_NONVIRTUAL_SHORT_METHOD_V
        ),
        fn_field!(
            78,
            "CallNonvirtualShortMethodA",
            "JNI_CallNonvirtualShortMethodA_t",
            FN_CALL_NONVIRTUAL_SHORT_METHOD_A
        ),
        fn_field!(
            79,
            "CallNonvirtualIntMethod",
            "JNI_CallNonvirtualIntMethod_t",
            FN_CALL_NONVIRTUAL_INT_METHOD
        ),
        fn_field!(
            80,
            "CallNonvirtualIntMethodV",
            "JNI_CallNonvirtualIntMethodV_t",
            FN_CALL_NONVIRTUAL_INT_METHOD_V
        ),
        fn_field!(
            81,
            "CallNonvirtualIntMethodA",
            "JNI_CallNonvirtualIntMethodA_t",
            FN_CALL_NONVIRTUAL_INT_METHOD_A
        ),
        fn_field!(
            82,
            "CallNonvirtualLongMethod",
            "JNI_CallNonvirtualLongMethod_t",
            FN_CALL_NONVIRTUAL_LONG_METHOD
        ),
        fn_field!(
            83,
            "CallNonvirtualLongMethodV",
            "JNI_CallNonvirtualLongMethodV_t",
            FN_CALL_NONVIRTUAL_LONG_METHOD_V
        ),
        fn_field!(
            84,
            "CallNonvirtualLongMethodA",
            "JNI_CallNonvirtualLongMethodA_t",
            FN_CALL_NONVIRTUAL_LONG_METHOD_A
        ),
        fn_field!(
            85,
            "CallNonvirtualFloatMethod",
            "JNI_CallNonvirtualFloatMethod_t",
            FN_CALL_NONVIRTUAL_FLOAT_METHOD
        ),
        fn_field!(
            86,
            "CallNonvirtualFloatMethodV",
            "JNI_CallNonvirtualFloatMethodV_t",
            FN_CALL_NONVIRTUAL_FLOAT_METHOD_V
        ),
        fn_field!(
            87,
            "CallNonvirtualFloatMethodA",
            "JNI_CallNonvirtualFloatMethodA_t",
            FN_CALL_NONVIRTUAL_FLOAT_METHOD_A
        ),
        fn_field!(
            88,
            "CallNonvirtualDoubleMethod",
            "JNI_CallNonvirtualDoubleMethod_t",
            FN_CALL_NONVIRTUAL_DOUBLE_METHOD
        ),
        fn_field!(
            89,
            "CallNonvirtualDoubleMethodV",
            "JNI_CallNonvirtualDoubleMethodV_t",
            FN_CALL_NONVIRTUAL_DOUBLE_METHOD_V
        ),
        fn_field!(
            90,
            "CallNonvirtualDoubleMethodA",
            "JNI_CallNonvirtualDoubleMethodA_t",
            FN_CALL_NONVIRTUAL_DOUBLE_METHOD_A
        ),
        fn_field!(
            91,
            "CallNonvirtualVoidMethod",
            "JNI_CallNonvirtualVoidMethod_t",
            FN_CALL_NONVIRTUAL_VOID_METHOD
        ),
        fn_field!(
            92,
            "CallNonvirtualVoidMethodV",
            "JNI_CallNonvirtualVoidMethodV_t",
            FN_CALL_NONVIRTUAL_VOID_METHOD_V
        ),
        fn_field!(
            93,
            "CallNonvirtualVoidMethodA",
            "JNI_CallNonvirtualVoidMethodA_t",
            FN_CALL_NONVIRTUAL_VOID_METHOD_A
        ),
        // 94..=112: instance fields
        fn_field!(94, "GetFieldID", "JNI_GetFieldID_t", FN_GET_FIELD_ID),
        fn_field!(
            95,
            "GetObjectField",
            "JNI_GetObjectField_t",
            FN_GET_OBJECT_FIELD
        ),
        fn_field!(
            96,
            "GetBooleanField",
            "JNI_GetBooleanField_t",
            FN_GET_BOOLEAN_FIELD
        ),
        fn_field!(97, "GetByteField", "JNI_GetByteField_t", FN_GET_BYTE_FIELD),
        fn_field!(98, "GetCharField", "JNI_GetCharField_t", FN_GET_CHAR_FIELD),
        fn_field!(
            99,
            "GetShortField",
            "JNI_GetShortField_t",
            FN_GET_SHORT_FIELD
        ),
        fn_field!(100, "GetIntField", "JNI_GetIntField_t", FN_GET_INT_FIELD),
        fn_field!(101, "GetLongField", "JNI_GetLongField_t", FN_GET_LONG_FIELD),
        fn_field!(
            102,
            "GetFloatField",
            "JNI_GetFloatField_t",
            FN_GET_FLOAT_FIELD
        ),
        fn_field!(
            103,
            "GetDoubleField",
            "JNI_GetDoubleField_t",
            FN_GET_DOUBLE_FIELD
        ),
        fn_field!(
            104,
            "SetObjectField",
            "JNI_SetObjectField_t",
            FN_SET_OBJECT_FIELD
        ),
        fn_field!(
            105,
            "SetBooleanField",
            "JNI_SetBooleanField_t",
            FN_SET_BOOLEAN_FIELD
        ),
        fn_field!(106, "SetByteField", "JNI_SetByteField_t", FN_SET_BYTE_FIELD),
        fn_field!(107, "SetCharField", "JNI_SetCharField_t", FN_SET_CHAR_FIELD),
        fn_field!(
            108,
            "SetShortField",
            "JNI_SetShortField_t",
            FN_SET_SHORT_FIELD
        ),
        fn_field!(109, "SetIntField", "JNI_SetIntField_t", FN_SET_INT_FIELD),
        fn_field!(110, "SetLongField", "JNI_SetLongField_t", FN_SET_LONG_FIELD),
        fn_field!(
            111,
            "SetFloatField",
            "JNI_SetFloatField_t",
            FN_SET_FLOAT_FIELD
        ),
        fn_field!(
            112,
            "SetDoubleField",
            "JNI_SetDoubleField_t",
            FN_SET_DOUBLE_FIELD
        ),
        // 113..=143: static methods
        fn_field!(
            113,
            "GetStaticMethodID",
            "JNI_GetStaticMethodID_t",
            FN_GET_STATIC_METHOD_ID
        ),
        fn_field!(
            114,
            "CallStaticObjectMethod",
            "JNI_CallStaticObjectMethod_t",
            FN_CALL_STATIC_OBJECT_METHOD
        ),
        fn_field!(
            115,
            "CallStaticObjectMethodV",
            "JNI_CallStaticObjectMethodV_t",
            FN_CALL_STATIC_OBJECT_METHOD_V
        ),
        fn_field!(
            116,
            "CallStaticObjectMethodA",
            "JNI_CallStaticObjectMethodA_t",
            FN_CALL_STATIC_OBJECT_METHOD_A
        ),
        fn_field!(
            117,
            "CallStaticBooleanMethod",
            "JNI_CallStaticBooleanMethod_t",
            FN_CALL_STATIC_BOOLEAN_METHOD
        ),
        fn_field!(
            118,
            "CallStaticBooleanMethodV",
            "JNI_CallStaticBooleanMethodV_t",
            FN_CALL_STATIC_BOOLEAN_METHOD_V
        ),
        fn_field!(
            119,
            "CallStaticBooleanMethodA",
            "JNI_CallStaticBooleanMethodA_t",
            FN_CALL_STATIC_BOOLEAN_METHOD_A
        ),
        fn_field!(
            120,
            "CallStaticByteMethod",
            "JNI_CallStaticByteMethod_t",
            FN_CALL_STATIC_BYTE_METHOD
        ),
        fn_field!(
            121,
            "CallStaticByteMethodV",
            "JNI_CallStaticByteMethodV_t",
            FN_CALL_STATIC_BYTE_METHOD_V
        ),
        fn_field!(
            122,
            "CallStaticByteMethodA",
            "JNI_CallStaticByteMethodA_t",
            FN_CALL_STATIC_BYTE_METHOD_A
        ),
        fn_field!(
            123,
            "CallStaticCharMethod",
            "JNI_CallStaticCharMethod_t",
            FN_CALL_STATIC_CHAR_METHOD
        ),
        fn_field!(
            124,
            "CallStaticCharMethodV",
            "JNI_CallStaticCharMethodV_t",
            FN_CALL_STATIC_CHAR_METHOD_V
        ),
        fn_field!(
            125,
            "CallStaticCharMethodA",
            "JNI_CallStaticCharMethodA_t",
            FN_CALL_STATIC_CHAR_METHOD_A
        ),
        fn_field!(
            126,
            "CallStaticShortMethod",
            "JNI_CallStaticShortMethod_t",
            FN_CALL_STATIC_SHORT_METHOD
        ),
        fn_field!(
            127,
            "CallStaticShortMethodV",
            "JNI_CallStaticShortMethodV_t",
            FN_CALL_STATIC_SHORT_METHOD_V
        ),
        fn_field!(
            128,
            "CallStaticShortMethodA",
            "JNI_CallStaticShortMethodA_t",
            FN_CALL_STATIC_SHORT_METHOD_A
        ),
        fn_field!(
            129,
            "CallStaticIntMethod",
            "JNI_CallStaticIntMethod_t",
            FN_CALL_STATIC_INT_METHOD
        ),
        fn_field!(
            130,
            "CallStaticIntMethodV",
            "JNI_CallStaticIntMethodV_t",
            FN_CALL_STATIC_INT_METHOD_V
        ),
        fn_field!(
            131,
            "CallStaticIntMethodA",
            "JNI_CallStaticIntMethodA_t",
            FN_CALL_STATIC_INT_METHOD_A
        ),
        fn_field!(
            132,
            "CallStaticLongMethod",
            "JNI_CallStaticLongMethod_t",
            FN_CALL_STATIC_LONG_METHOD
        ),
        fn_field!(
            133,
            "CallStaticLongMethodV",
            "JNI_CallStaticLongMethodV_t",
            FN_CALL_STATIC_LONG_METHOD_V
        ),
        fn_field!(
            134,
            "CallStaticLongMethodA",
            "JNI_CallStaticLongMethodA_t",
            FN_CALL_STATIC_LONG_METHOD_A
        ),
        fn_field!(
            135,
            "CallStaticFloatMethod",
            "JNI_CallStaticFloatMethod_t",
            FN_CALL_STATIC_FLOAT_METHOD
        ),
        fn_field!(
            136,
            "CallStaticFloatMethodV",
            "JNI_CallStaticFloatMethodV_t",
            FN_CALL_STATIC_FLOAT_METHOD_V
        ),
        fn_field!(
            137,
            "CallStaticFloatMethodA",
            "JNI_CallStaticFloatMethodA_t",
            FN_CALL_STATIC_FLOAT_METHOD_A
        ),
        fn_field!(
            138,
            "CallStaticDoubleMethod",
            "JNI_CallStaticDoubleMethod_t",
            FN_CALL_STATIC_DOUBLE_METHOD
        ),
        fn_field!(
            139,
            "CallStaticDoubleMethodV",
            "JNI_CallStaticDoubleMethodV_t",
            FN_CALL_STATIC_DOUBLE_METHOD_V
        ),
        fn_field!(
            140,
            "CallStaticDoubleMethodA",
            "JNI_CallStaticDoubleMethodA_t",
            FN_CALL_STATIC_DOUBLE_METHOD_A
        ),
        fn_field!(
            141,
            "CallStaticVoidMethod",
            "JNI_CallStaticVoidMethod_t",
            FN_CALL_STATIC_VOID_METHOD
        ),
        fn_field!(
            142,
            "CallStaticVoidMethodV",
            "JNI_CallStaticVoidMethodV_t",
            FN_CALL_STATIC_VOID_METHOD_V
        ),
        fn_field!(
            143,
            "CallStaticVoidMethodA",
            "JNI_CallStaticVoidMethodA_t",
            FN_CALL_STATIC_VOID_METHOD_A
        ),
        // 144..=162: static fields
        fn_field!(
            144,
            "GetStaticFieldID",
            "JNI_GetStaticFieldID_t",
            FN_GET_STATIC_FIELD_ID
        ),
        fn_field!(
            145,
            "GetStaticObjectField",
            "JNI_GetStaticObjectField_t",
            FN_GET_STATIC_OBJECT_FIELD
        ),
        fn_field!(
            146,
            "GetStaticBooleanField",
            "JNI_GetStaticBooleanField_t",
            FN_GET_STATIC_BOOLEAN_FIELD
        ),
        fn_field!(
            147,
            "GetStaticByteField",
            "JNI_GetStaticByteField_t",
            FN_GET_STATIC_BYTE_FIELD
        ),
        fn_field!(
            148,
            "GetStaticCharField",
            "JNI_GetStaticCharField_t",
            FN_GET_STATIC_CHAR_FIELD
        ),
        fn_field!(
            149,
            "GetStaticShortField",
            "JNI_GetStaticShortField_t",
            FN_GET_STATIC_SHORT_FIELD
        ),
        fn_field!(
            150,
            "GetStaticIntField",
            "JNI_GetStaticIntField_t",
            FN_GET_STATIC_INT_FIELD
        ),
        fn_field!(
            151,
            "GetStaticLongField",
            "JNI_GetStaticLongField_t",
            FN_GET_STATIC_LONG_FIELD
        ),
        fn_field!(
            152,
            "GetStaticFloatField",
            "JNI_GetStaticFloatField_t",
            FN_GET_STATIC_FLOAT_FIELD
        ),
        fn_field!(
            153,
            "GetStaticDoubleField",
            "JNI_GetStaticDoubleField_t",
            FN_GET_STATIC_DOUBLE_FIELD
        ),
        fn_field!(
            154,
            "SetStaticObjectField",
            "JNI_SetStaticObjectField_t",
            FN_SET_STATIC_OBJECT_FIELD
        ),
        fn_field!(
            155,
            "SetStaticBooleanField",
            "JNI_SetStaticBooleanField_t",
            FN_SET_STATIC_BOOLEAN_FIELD
        ),
        fn_field!(
            156,
            "SetStaticByteField",
            "JNI_SetStaticByteField_t",
            FN_SET_STATIC_BYTE_FIELD
        ),
        fn_field!(
            157,
            "SetStaticCharField",
            "JNI_SetStaticCharField_t",
            FN_SET_STATIC_CHAR_FIELD
        ),
        fn_field!(
            158,
            "SetStaticShortField",
            "JNI_SetStaticShortField_t",
            FN_SET_STATIC_SHORT_FIELD
        ),
        fn_field!(
            159,
            "SetStaticIntField",
            "JNI_SetStaticIntField_t",
            FN_SET_STATIC_INT_FIELD
        ),
        fn_field!(
            160,
            "SetStaticLongField",
            "JNI_SetStaticLongField_t",
            FN_SET_STATIC_LONG_FIELD
        ),
        fn_field!(
            161,
            "SetStaticFloatField",
            "JNI_SetStaticFloatField_t",
            FN_SET_STATIC_FLOAT_FIELD
        ),
        fn_field!(
            162,
            "SetStaticDoubleField",
            "JNI_SetStaticDoubleField_t",
            FN_SET_STATIC_DOUBLE_FIELD
        ),
        // 163..=174: strings and object arrays
        fn_field!(163, "NewString", "JNI_NewString_t", FN_NEW_STRING),
        fn_field!(
            164,
            "GetStringLength",
            "JNI_GetStringLength_t",
            FN_GET_STRING_LENGTH
        ),
        fn_field!(
            165,
            "GetStringChars",
            "JNI_GetStringChars_t",
            FN_GET_STRING_CHARS
        ),
        fn_field!(
            166,
            "ReleaseStringChars",
            "JNI_ReleaseStringChars_t",
            FN_RELEASE_STRING_CHARS
        ),
        fn_field!(167, "NewStringUTF", "JNI_NewStringUTF_t", FN_NEW_STRING_UTF),
        fn_field!(
            168,
            "GetStringUTFLength",
            "JNI_GetStringUTFLength_t",
            FN_GET_STRING_UTF_LENGTH
        ),
        fn_field!(
            169,
            "GetStringUTFChars",
            "JNI_GetStringUTFChars_t",
            FN_GET_STRING_UTF_CHARS
        ),
        fn_field!(
            170,
            "ReleaseStringUTFChars",
            "JNI_ReleaseStringUTFChars_t",
            FN_RELEASE_STRING_UTF_CHARS
        ),
        fn_field!(
            171,
            "GetArrayLength",
            "JNI_GetArrayLength_t",
            FN_GET_ARRAY_LENGTH
        ),
        fn_field!(
            172,
            "NewObjectArray",
            "JNI_NewObjectArray_t",
            FN_NEW_OBJECT_ARRAY
        ),
        fn_field!(
            173,
            "GetObjectArrayElement",
            "JNI_GetObjectArrayElement_t",
            FN_GET_OBJECT_ARRAY_ELEMENT
        ),
        fn_field!(
            174,
            "SetObjectArrayElement",
            "JNI_SetObjectArrayElement_t",
            FN_SET_OBJECT_ARRAY_ELEMENT
        ),
        // 175..=182: New<Prim>Array
        fn_field!(
            175,
            "NewBooleanArray",
            "JNI_NewBooleanArray_t",
            FN_NEW_BOOLEAN_ARRAY
        ),
        fn_field!(176, "NewByteArray", "JNI_NewByteArray_t", FN_NEW_BYTE_ARRAY),
        fn_field!(177, "NewCharArray", "JNI_NewCharArray_t", FN_NEW_CHAR_ARRAY),
        fn_field!(
            178,
            "NewShortArray",
            "JNI_NewShortArray_t",
            FN_NEW_SHORT_ARRAY
        ),
        fn_field!(179, "NewIntArray", "JNI_NewIntArray_t", FN_NEW_INT_ARRAY),
        fn_field!(180, "NewLongArray", "JNI_NewLongArray_t", FN_NEW_LONG_ARRAY),
        fn_field!(
            181,
            "NewFloatArray",
            "JNI_NewFloatArray_t",
            FN_NEW_FLOAT_ARRAY
        ),
        fn_field!(
            182,
            "NewDoubleArray",
            "JNI_NewDoubleArray_t",
            FN_NEW_DOUBLE_ARRAY
        ),
        // 183..=190: Get<Prim>ArrayElements
        fn_field!(
            183,
            "GetBooleanArrayElements",
            "JNI_GetBooleanArrayElements_t",
            FN_GET_BOOLEAN_ARRAY_ELEMENTS
        ),
        fn_field!(
            184,
            "GetByteArrayElements",
            "JNI_GetByteArrayElements_t",
            FN_GET_BYTE_ARRAY_ELEMENTS
        ),
        fn_field!(
            185,
            "GetCharArrayElements",
            "JNI_GetCharArrayElements_t",
            FN_GET_CHAR_ARRAY_ELEMENTS
        ),
        fn_field!(
            186,
            "GetShortArrayElements",
            "JNI_GetShortArrayElements_t",
            FN_GET_SHORT_ARRAY_ELEMENTS
        ),
        fn_field!(
            187,
            "GetIntArrayElements",
            "JNI_GetIntArrayElements_t",
            FN_GET_INT_ARRAY_ELEMENTS
        ),
        fn_field!(
            188,
            "GetLongArrayElements",
            "JNI_GetLongArrayElements_t",
            FN_GET_LONG_ARRAY_ELEMENTS
        ),
        fn_field!(
            189,
            "GetFloatArrayElements",
            "JNI_GetFloatArrayElements_t",
            FN_GET_FLOAT_ARRAY_ELEMENTS
        ),
        fn_field!(
            190,
            "GetDoubleArrayElements",
            "JNI_GetDoubleArrayElements_t",
            FN_GET_DOUBLE_ARRAY_ELEMENTS
        ),
        // 191..=198: Release<Prim>ArrayElements
        fn_field!(
            191,
            "ReleaseBooleanArrayElements",
            "JNI_ReleaseBooleanArrayElements_t",
            FN_RELEASE_BOOLEAN_ARRAY_ELEMENTS
        ),
        fn_field!(
            192,
            "ReleaseByteArrayElements",
            "JNI_ReleaseByteArrayElements_t",
            FN_RELEASE_BYTE_ARRAY_ELEMENTS
        ),
        fn_field!(
            193,
            "ReleaseCharArrayElements",
            "JNI_ReleaseCharArrayElements_t",
            FN_RELEASE_CHAR_ARRAY_ELEMENTS
        ),
        fn_field!(
            194,
            "ReleaseShortArrayElements",
            "JNI_ReleaseShortArrayElements_t",
            FN_RELEASE_SHORT_ARRAY_ELEMENTS
        ),
        fn_field!(
            195,
            "ReleaseIntArrayElements",
            "JNI_ReleaseIntArrayElements_t",
            FN_RELEASE_INT_ARRAY_ELEMENTS
        ),
        fn_field!(
            196,
            "ReleaseLongArrayElements",
            "JNI_ReleaseLongArrayElements_t",
            FN_RELEASE_LONG_ARRAY_ELEMENTS
        ),
        fn_field!(
            197,
            "ReleaseFloatArrayElements",
            "JNI_ReleaseFloatArrayElements_t",
            FN_RELEASE_FLOAT_ARRAY_ELEMENTS
        ),
        fn_field!(
            198,
            "ReleaseDoubleArrayElements",
            "JNI_ReleaseDoubleArrayElements_t",
            FN_RELEASE_DOUBLE_ARRAY_ELEMENTS
        ),
        // 199..=206: Get<Prim>ArrayRegion
        fn_field!(
            199,
            "GetBooleanArrayRegion",
            "JNI_GetBooleanArrayRegion_t",
            FN_GET_BOOLEAN_ARRAY_REGION
        ),
        fn_field!(
            200,
            "GetByteArrayRegion",
            "JNI_GetByteArrayRegion_t",
            FN_GET_BYTE_ARRAY_REGION
        ),
        fn_field!(
            201,
            "GetCharArrayRegion",
            "JNI_GetCharArrayRegion_t",
            FN_GET_CHAR_ARRAY_REGION
        ),
        fn_field!(
            202,
            "GetShortArrayRegion",
            "JNI_GetShortArrayRegion_t",
            FN_GET_SHORT_ARRAY_REGION
        ),
        fn_field!(
            203,
            "GetIntArrayRegion",
            "JNI_GetIntArrayRegion_t",
            FN_GET_INT_ARRAY_REGION
        ),
        fn_field!(
            204,
            "GetLongArrayRegion",
            "JNI_GetLongArrayRegion_t",
            FN_GET_LONG_ARRAY_REGION
        ),
        fn_field!(
            205,
            "GetFloatArrayRegion",
            "JNI_GetFloatArrayRegion_t",
            FN_GET_FLOAT_ARRAY_REGION
        ),
        fn_field!(
            206,
            "GetDoubleArrayRegion",
            "JNI_GetDoubleArrayRegion_t",
            FN_GET_DOUBLE_ARRAY_REGION
        ),
        // 207..=214: Set<Prim>ArrayRegion
        fn_field!(
            207,
            "SetBooleanArrayRegion",
            "JNI_SetBooleanArrayRegion_t",
            FN_SET_BOOLEAN_ARRAY_REGION
        ),
        fn_field!(
            208,
            "SetByteArrayRegion",
            "JNI_SetByteArrayRegion_t",
            FN_SET_BYTE_ARRAY_REGION
        ),
        fn_field!(
            209,
            "SetCharArrayRegion",
            "JNI_SetCharArrayRegion_t",
            FN_SET_CHAR_ARRAY_REGION
        ),
        fn_field!(
            210,
            "SetShortArrayRegion",
            "JNI_SetShortArrayRegion_t",
            FN_SET_SHORT_ARRAY_REGION
        ),
        fn_field!(
            211,
            "SetIntArrayRegion",
            "JNI_SetIntArrayRegion_t",
            FN_SET_INT_ARRAY_REGION
        ),
        fn_field!(
            212,
            "SetLongArrayRegion",
            "JNI_SetLongArrayRegion_t",
            FN_SET_LONG_ARRAY_REGION
        ),
        fn_field!(
            213,
            "SetFloatArrayRegion",
            "JNI_SetFloatArrayRegion_t",
            FN_SET_FLOAT_ARRAY_REGION
        ),
        fn_field!(
            214,
            "SetDoubleArrayRegion",
            "JNI_SetDoubleArrayRegion_t",
            FN_SET_DOUBLE_ARRAY_REGION
        ),
        // 215..=232: natives, monitors, VM, critical, weak refs, buffers, ref type
        fn_field!(
            215,
            "RegisterNatives",
            "JNI_RegisterNatives_t",
            FN_REGISTER_NATIVES
        ),
        fn_field!(
            216,
            "UnregisterNatives",
            "JNI_UnregisterNatives_t",
            FN_UNREGISTER_NATIVES
        ),
        fn_field!(217, "MonitorEnter", "JNI_MonitorEnter_t", FN_MONITOR_ENTER),
        fn_field!(218, "MonitorExit", "JNI_MonitorExit_t", FN_MONITOR_EXIT),
        fn_field!(219, "GetJavaVM", "JNI_GetJavaVM_t", FN_GET_JAVA_VM),
        fn_field!(
            220,
            "GetStringRegion",
            "JNI_GetStringRegion_t",
            FN_GET_STRING_REGION
        ),
        fn_field!(
            221,
            "GetStringUTFRegion",
            "JNI_GetStringUTFRegion_t",
            FN_GET_STRING_UTF_REGION
        ),
        fn_field!(
            222,
            "GetPrimitiveArrayCritical",
            "JNI_GetPrimitiveArrayCritical_t",
            FN_GET_PRIMITIVE_ARRAY_CRITICAL
        ),
        fn_field!(
            223,
            "ReleasePrimitiveArrayCritical",
            "JNI_ReleasePrimitiveArrayCritical_t",
            FN_RELEASE_PRIMITIVE_ARRAY_CRITICAL
        ),
        fn_field!(
            224,
            "GetStringCritical",
            "JNI_GetStringCritical_t",
            FN_GET_STRING_CRITICAL
        ),
        fn_field!(
            225,
            "ReleaseStringCritical",
            "JNI_ReleaseStringCritical_t",
            FN_RELEASE_STRING_CRITICAL
        ),
        fn_field!(
            226,
            "NewWeakGlobalRef",
            "JNI_NewWeakGlobalRef_t",
            FN_NEW_WEAK_GLOBAL_REF
        ),
        fn_field!(
            227,
            "DeleteWeakGlobalRef",
            "JNI_DeleteWeakGlobalRef_t",
            FN_DELETE_WEAK_GLOBAL_REF
        ),
        fn_field!(
            228,
            "ExceptionCheck",
            "JNI_ExceptionCheck_t",
            FN_EXCEPTION_CHECK
        ),
        fn_field!(
            229,
            "NewDirectByteBuffer",
            "JNI_NewDirectByteBuffer_t",
            FN_NEW_DIRECT_BYTE_BUFFER
        ),
        fn_field!(
            230,
            "GetDirectBufferAddress",
            "JNI_GetDirectBufferAddress_t",
            FN_GET_DIRECT_BUFFER_ADDRESS
        ),
        fn_field!(
            231,
            "GetDirectBufferCapacity",
            "JNI_GetDirectBufferCapacity_t",
            FN_GET_DIRECT_BUFFER_CAPACITY
        ),
        fn_field!(
            232,
            "GetObjectRefType",
            "JNI_GetObjectRefType_t",
            FN_GET_OBJECT_REF_TYPE
        ),
    ],
};

// --- JNIInvokeInterface (slots 0..=7) ----------------------------------------

static FN_DESTROY_JAVA_VM: FnSig = sig("DestroyJavaVM", Some(JINT), &[("vm", p_java_vm!())]);
static FN_ATTACH_CURRENT_THREAD: FnSig = sig(
    "AttachCurrentThread",
    Some(JINT),
    &[
        ("vm", p_java_vm!()),
        ("p_env", p_jni_env_out!()),
        ("thr_args", VOID_P),
    ],
);
static FN_DETACH_CURRENT_THREAD: FnSig =
    sig("DetachCurrentThread", Some(JINT), &[("vm", p_java_vm!())]);
static FN_GET_ENV: FnSig = sig(
    "GetEnv",
    Some(JINT),
    &[
        ("vm", p_java_vm!()),
        ("penv", p_jni_env_out!()),
        ("version", JINT),
    ],
);
static FN_ATTACH_CURRENT_THREAD_AS_DAEMON: FnSig = sig(
    "AttachCurrentThreadAsDaemon",
    Some(JINT),
    &[
        ("vm", p_java_vm!()),
        ("p_env", p_jni_env_out!()),
        ("thr_args", VOID_P),
    ],
);

pub static JNI_INVOKE_INTERFACE: Layout = Layout {
    tag: "JNIInvokeInterface",
    size: 8 * 8,
    fields: &[
        field(0x00, "reserved0", VOID_P),
        field(0x08, "reserved1", VOID_P),
        field(0x10, "reserved2", VOID_P),
        fn_field!(
            3,
            "DestroyJavaVM",
            "JNI_DestroyJavaVM_t",
            FN_DESTROY_JAVA_VM
        ),
        fn_field!(
            4,
            "AttachCurrentThread",
            "JNI_AttachCurrentThread_t",
            FN_ATTACH_CURRENT_THREAD
        ),
        fn_field!(
            5,
            "DetachCurrentThread",
            "JNI_DetachCurrentThread_t",
            FN_DETACH_CURRENT_THREAD
        ),
        fn_field!(6, "GetEnv", "JNI_GetEnv_t", FN_GET_ENV),
        fn_field!(
            7,
            "AttachCurrentThreadAsDaemon",
            "JNI_AttachCurrentThreadAsDaemon_t",
            FN_ATTACH_CURRENT_THREAD_AS_DAEMON
        ),
    ],
};

pub fn layout_by_tag(tag: &str) -> Option<&'static Layout> {
    [
        &JNI_ENV,
        &JAVA_VM,
        &JNI_NATIVE_INTERFACE,
        &JNI_INVOKE_INTERFACE,
        &JNI_NATIVE_METHOD,
    ]
    .into_iter()
    .find(|layout| layout.tag == tag)
}

pub fn native_method_at(offset: u64) -> Option<&'static FnSig> {
    method_at_stride(&JNI_NATIVE_INTERFACE, offset, 8)
}

pub fn invoke_method_at(offset: u64) -> Option<&'static FnSig> {
    method_at_stride(&JNI_INVOKE_INTERFACE, offset, 8)
}

fn method_at_stride(
    layout: &'static Layout,
    offset: u64,
    ptr_bytes: u64,
) -> Option<&'static FnSig> {
    if !matches!(ptr_bytes, 4 | 8) || offset % ptr_bytes != 0 {
        return None;
    }
    let idx = usize::try_from(offset / ptr_bytes).ok()?;
    let field = layout.fields.get(idx)?;
    match field.ty {
        K::P(_, To::Fn(signature)) => Some(signature),
        _ => None,
    }
}

/// Whether `signature` writes `JNIEnv *` through its second parameter (`x1`/`rsi`),
/// or `JavaVM *` via `GetJavaVM`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JniHandleKind {
    Env,
    Vm,
}

impl JniHandleKind {
    pub fn method_at(self, offset: u64) -> Option<&'static FnSig> {
        self.method_at_stride(offset, 8)
    }

    pub fn method_at_stride(self, offset: u64, ptr_bytes: u64) -> Option<&'static FnSig> {
        let layout = match self {
            Self::Env => &JNI_NATIVE_INTERFACE,
            Self::Vm => &JNI_INVOKE_INTERFACE,
        };
        method_at_stride(layout, offset, ptr_bytes)
    }

    pub fn pointer_type(self) -> &'static K {
        match self {
            Self::Env => &JNI_ENV_PTR,
            Self::Vm => &JAVA_VM_PTR,
        }
    }
}

pub fn out_param_handle_kind(signature: &'static FnSig) -> Option<JniHandleKind> {
    match signature.name {
        "GetEnv" | "AttachCurrentThread" | "AttachCurrentThreadAsDaemon" => {
            Some(JniHandleKind::Env)
        }
        "GetJavaVM" => Some(JniHandleKind::Vm),
        _ => None,
    }
}

// --- Function signatures from symbols & descriptors -------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JniParamSlot {
    Typed(Option<String>, K),
    SkipInt,
    SkipFloat,
}

impl PartialEq for K {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (K::U(a, ab), K::U(b, bb)) => a == b && ab == bb,
            (K::S(a, ab), K::S(b, bb)) => a == b && ab == bb,
            (K::F(a, ab), K::F(b, bb)) => a == b && ab == bb,
            (K::P(a, _), K::P(b, _)) => a == b,
            _ => false,
        }
    }
}

impl Eq for K {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JniReturn {
    Unknown,
    Void,
    Typed(K),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JniFunctionSig {
    pub symbol: String,
    pub params: Vec<JniParamSlot>,
    pub returns: JniReturn,
    pub complete_params: bool,
    pub descriptor: Option<String>,
}

impl JniFunctionSig {
    pub(crate) fn param_classes(&self) -> Option<Vec<ParamClass>> {
        if !self.complete_params {
            return None;
        }
        Some(
            self.params
                .iter()
                .map(|slot| match slot {
                    JniParamSlot::Typed(_, K::F(..)) | JniParamSlot::SkipFloat => ParamClass::Float,
                    _ => ParamClass::Integer,
                })
                .collect(),
        )
    }

    pub fn float_param_count(&self) -> Option<u8> {
        let classes = self.param_classes()?;
        u8::try_from(
            classes
                .into_iter()
                .filter(|c| *c == ParamClass::Float)
                .count(),
        )
        .ok()
    }

    pub fn returns_non_float(&self) -> bool {
        match self.returns {
            JniReturn::Unknown => false,
            JniReturn::Void => true,
            JniReturn::Typed(k) => !matches!(k, K::F(..)),
        }
    }

    /// Which GPR register holds `JNIEnv *` or `JavaVM *` at entry, when known.
    pub fn entry_handles(&self) -> Vec<(usize, JniHandleKind)> {
        let mut out = Vec::new();
        let mut gpr = 0usize;
        for slot in &self.params {
            match slot {
                JniParamSlot::Typed(_, ty) => {
                    if !matches!(ty, K::F(..)) {
                        if let K::P(_, To::Struct(layout)) = ty {
                            if layout.tag == JNI_ENV.tag {
                                out.push((gpr, JniHandleKind::Env));
                            } else if layout.tag == JAVA_VM.tag {
                                out.push((gpr, JniHandleKind::Vm));
                            }
                        }
                        gpr += 1;
                    }
                }
                JniParamSlot::SkipInt => gpr += 1,
                JniParamSlot::SkipFloat => {}
            }
        }
        out
    }
}

pub fn inferred_env_sig() -> JniFunctionSig {
    JniFunctionSig {
        symbol: "inferred_jni_env".to_owned(),
        params: vec![JniParamSlot::Typed(Some("env".to_owned()), p_jni_env!())],
        returns: JniReturn::Unknown,
        complete_params: false,
        descriptor: None,
    }
}

pub fn signature_for_symbol(name: &str) -> Option<JniFunctionSig> {
    let base = name.split('@').next().unwrap_or(name);
    if base == "JNI_OnLoad" {
        return Some(JniFunctionSig {
            symbol: base.to_owned(),
            params: vec![
                JniParamSlot::Typed(Some("vm".to_owned()), p_java_vm!()),
                JniParamSlot::Typed(Some("reserved".to_owned()), VOID_P),
            ],
            returns: JniReturn::Typed(JINT),
            complete_params: true,
            descriptor: None,
        });
    }
    if base == "JNI_OnUnload" {
        return Some(JniFunctionSig {
            symbol: base.to_owned(),
            params: vec![
                JniParamSlot::Typed(Some("vm".to_owned()), p_java_vm!()),
                JniParamSlot::Typed(Some("reserved".to_owned()), VOID_P),
            ],
            returns: JniReturn::Void,
            complete_params: true,
            descriptor: None,
        });
    }
    if let Some(rest) = base.strip_prefix("Java_") {
        return parse_java_export(base, rest);
    }
    if base.starts_with("_Z") && (base.contains("7_JNIEnv") || base.contains("7_JavaVM")) {
        return parse_itanium_jni(base);
    }
    None
}

/// Whether `symbol` is an un-overloaded SWIG JNI setter wrapper
/// (`Java_<pkg>_<Mod>JNI_<Cls>_1<field>_1set`), which returns `void` and
/// passes its scalar/object field value as its final argument.
pub(crate) fn is_swig_jni_void_setter(symbol: &str) -> bool {
    let base = symbol.split('@').next().unwrap_or(symbol);
    base.starts_with("Java_")
        && !base.contains("__")
        && base.contains("JNI_")
        && base.ends_with("_1set")
}

/// Conservative ordered parameter classes for an un-overloaded `Java_*`
/// JNI export whose body reads both GPR and FPR parameters:
/// - `observed_gprs == 2 && observed_fprs >= 1`: only `(JNIEnv *, jobject/jclass)`
///   precede the float parameters -> `[Integer, Integer, Float...]`.
/// - SWIG `*_1set` setter (`observed_gprs >= 3 && observed_fprs == 1`):
///   `(JNIEnv *, jclass, jarg1..., float val)` -> `[Integer; gprs] + [Float]`.
pub(crate) fn unoverloaded_jni_param_classes(
    symbol: &str,
    observed_gprs: usize,
    observed_fprs: usize,
) -> Option<Vec<ParamClass>> {
    let base = symbol.split('@').next().unwrap_or(symbol);
    let rest = base.strip_prefix("Java_")?;
    if rest.is_empty() || rest.contains("__") || !rest.contains('_') {
        return None;
    }
    if observed_gprs == 2 && observed_fprs >= 1 {
        let mut out = vec![ParamClass::Integer, ParamClass::Integer];
        out.extend(std::iter::repeat_n(ParamClass::Float, observed_fprs));
        return Some(out);
    }
    if is_swig_jni_void_setter(base) && observed_gprs >= 3 && observed_fprs == 1 {
        let mut out = vec![ParamClass::Integer; observed_gprs];
        out.push(ParamClass::Float);
        return Some(out);
    }
    None
}

fn unescape_jni_component(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'_' {
            i += 1;
            let code = *bytes.get(i)?;
            match code {
                b'0' => {
                    let hex = std::str::from_utf8(bytes.get(i + 1..i + 5)?).ok()?;
                    let value = u32::from_str_radix(hex, 16).ok()?;
                    let ch = char::from_u32(value)?;
                    out.push(ch);
                    i += 5;
                }
                b'1' => {
                    out.push('_');
                    i += 1;
                }
                b'2' => {
                    out.push(';');
                    i += 1;
                }
                b'3' => {
                    out.push('[');
                    i += 1;
                }
                _ => {
                    // Any single underscore inside a JNI export signature separates path
                    // segments in `L...;` (or package segments in `Java_pkg_Cls_meth`).
                    out.push('/');
                }
            }
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    Some(out)
}

fn parse_java_export(symbol: &str, rest: &str) -> Option<JniFunctionSig> {
    let mut params = vec![
        JniParamSlot::Typed(Some("env".to_owned()), p_jni_env!()),
        JniParamSlot::Typed(Some("thiz".to_owned()), JOBJECT),
    ];
    let Some(split) = rest.find("__") else {
        if rest.is_empty() || !rest.contains('_') {
            return None;
        }
        return Some(JniFunctionSig {
            symbol: symbol.to_owned(),
            params,
            returns: JniReturn::Unknown,
            complete_params: false,
            descriptor: None,
        });
    };
    let prefix = &rest[..split];
    if prefix.is_empty() || !prefix.contains('_') {
        return None;
    }
    let mangled_args = &rest[split + 2..];
    let descriptor = unescape_jni_component(mangled_args)?;
    let parsed = parse_descriptor_params(&descriptor, true)?;
    for (idx, k) in parsed.into_iter().enumerate() {
        params.push(JniParamSlot::Typed(Some(format!("arg{}", idx + 1)), k));
    }
    Some(JniFunctionSig {
        symbol: symbol.to_owned(),
        params,
        returns: JniReturn::Unknown,
        complete_params: true,
        descriptor: None,
    })
}

pub fn parse_registered_method(name: &str, descriptor: &str) -> Option<JniFunctionSig> {
    if name.is_empty()
        || name.len() > 256
        || !name.bytes().all(|b| matches!(b, 0x21..=0x7e))
        || descriptor.len() > 1024
        || !descriptor.starts_with('(')
    {
        return None;
    }
    let close = descriptor.find(')')?;
    let arg_desc = &descriptor[1..close];
    let ret_desc = &descriptor[close + 1..];
    let arg_types = parse_descriptor_params(arg_desc, false)?;
    let returns = if ret_desc == "V" {
        JniReturn::Void
    } else {
        let (ret_k, rest) = parse_descriptor_one(ret_desc, false)?;
        if !rest.is_empty() {
            return None;
        }
        JniReturn::Typed(ret_k)
    };
    let mut params = Vec::with_capacity(2 + arg_types.len());
    params.push(JniParamSlot::Typed(Some("env".to_owned()), p_jni_env!()));
    params.push(JniParamSlot::Typed(Some("thiz".to_owned()), JOBJECT));
    for (idx, k) in arg_types.into_iter().enumerate() {
        params.push(JniParamSlot::Typed(Some(format!("arg{}", idx + 1)), k));
    }
    Some(JniFunctionSig {
        symbol: name.to_owned(),
        params,
        returns,
        complete_params: true,
        descriptor: Some(descriptor.to_owned()),
    })
}

fn parse_descriptor_params(mut s: &str, allow_mangled_sep: bool) -> Option<Vec<K>> {
    let mut out = Vec::new();
    while !s.is_empty() {
        let (k, rest) = parse_descriptor_one(s, allow_mangled_sep)?;
        out.push(k);
        s = rest;
    }
    Some(out)
}

fn parse_descriptor_one(s: &str, allow_mangled_sep: bool) -> Option<(K, &str)> {
    let bytes = s.as_bytes();
    let first = *bytes.first()?;
    match first {
        b'Z' => Some((JBOOLEAN, &s[1..])),
        b'B' => Some((JBYTE, &s[1..])),
        b'C' => Some((JCHAR, &s[1..])),
        b'S' => Some((JSHORT, &s[1..])),
        b'I' => Some((JINT, &s[1..])),
        b'J' => Some((JLONG, &s[1..])),
        b'F' => Some((JFLOAT, &s[1..])),
        b'D' => Some((JDOUBLE, &s[1..])),
        b'L' => {
            let semi = s[1..].find(';')?;
            let class_name = &s[1..1 + semi];
            if class_name.is_empty()
                || !class_name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'$'))
            {
                return None;
            }
            let _ = allow_mangled_sep;
            let ty = match class_name {
                "java/lang/String" => JSTRING,
                "java/lang/Class" => JCLASS,
                "java/lang/Throwable" => JTHROWABLE,
                _ => JOBJECT,
            };
            Some((ty, &s[1 + semi + 1..]))
        }
        b'[' => {
            let mut dims = 0usize;
            while bytes.get(dims) == Some(&b'[') {
                dims += 1;
            }
            let tail = &s[dims..];
            let (elem, rest) = parse_descriptor_one(tail, allow_mangled_sep)?;
            let ty = if dims > 1 {
                JOBJECT_ARRAY
            } else {
                match tail.as_bytes().first()? {
                    b'Z' => JBOOLEAN_ARRAY,
                    b'B' => JBYTE_ARRAY,
                    b'C' => JCHAR_ARRAY,
                    b'S' => JSHORT_ARRAY,
                    b'I' => JINT_ARRAY,
                    b'J' => JLONG_ARRAY,
                    b'F' => JFLOAT_ARRAY,
                    b'D' => JDOUBLE_ARRAY,
                    _ => {
                        let _ = elem;
                        JOBJECT_ARRAY
                    }
                }
            };
            Some((ty, rest))
        }
        _ => None,
    }
}

// --- Itanium C++ `_Z...` containing `7_JNIEnv` / `7_JavaVM` -------------------

#[derive(Clone, Copy)]
enum ItaniumSlotKind {
    Int,
    Float,
    StructJniEnv,
    StructJavaVm,
    PtrJniEnv,
    PtrJavaVm,
    Void,
}

struct ItaniumJniEncoding {
    is_member: bool,
    receiver_handle: Option<JniHandleKind>,
    returns: JniReturn,
}

fn jni_table_method_sig(layout: &'static Layout, method_name: &str) -> Option<&'static FnSig> {
    layout.fields.iter().find_map(|f| {
        if f.name != method_name {
            return None;
        }
        match f.ty {
            K::P(_, To::Fn(sig)) => Some(sig),
            _ => None,
        }
    })
}

struct ItaniumParser<'a> {
    input: &'a [u8],
    pos: usize,
    subs: Vec<ItaniumSlotKind>,
}

impl<'a> ItaniumParser<'a> {
    fn peek(&self) -> Option<u8> {
        self.input.get(self.pos).copied()
    }

    fn take(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn eat_digits(&mut self) -> Option<usize> {
        let start = self.pos;
        while self.peek().is_some_and(|b| b.is_ascii_digit()) {
            self.pos += 1;
        }
        if self.pos == start {
            return None;
        }
        std::str::from_utf8(&self.input[start..self.pos])
            .ok()?
            .parse()
            .ok()
    }

    fn skip_source_name(&mut self) -> Option<&'a [u8]> {
        let len = self.eat_digits()?;
        let end = self.pos.checked_add(len)?;
        let slice = self.input.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }

    fn skip_abi_tags(&mut self) {
        while self.input.get(self.pos..self.pos + 2) == Some(b"B[")
            || self.input.get(self.pos) == Some(&b'B')
        {
            if self.input.get(self.pos..self.pos + 1) == Some(b"B") {
                self.pos += 1;
                if self.skip_source_name().is_none() {
                    break;
                }
            }
        }
    }

    fn skip_template_args(&mut self) -> Option<()> {
        if self.take()? != b'I' {
            return None;
        }
        let mut depth = 1usize;
        while depth > 0 {
            match self.peek()? {
                b'I' => {
                    self.pos += 1;
                    depth += 1;
                }
                b'E' => {
                    self.pos += 1;
                    depth -= 1;
                }
                b'0'..=b'9' => {
                    self.skip_source_name()?;
                }
                b'L' => {
                    self.pos += 1;
                    while self.take()? != b'E' {}
                }
                _ => self.pos += 1,
            }
        }
        Some(())
    }

    /// Returns `Some` if unambiguously a non-static member function
    /// (CV/ref qualifiers, ctor/dtor, or known `_JNIEnv` / `_JavaVM` interface
    /// method) or a free function (`_Z<len>...`), or `None` when ambiguous or
    /// unsupported.
    fn parse_encoding(&mut self) -> Option<ItaniumJniEncoding> {
        if self.input.get(self.pos..self.pos + 2) != Some(b"_Z") {
            return None;
        }
        self.pos += 2;
        if self.peek() == Some(b'L') {
            self.pos += 1;
        }
        if self.peek() == Some(b'N') {
            self.pos += 1;
            let mut has_cv_or_ref = false;
            while matches!(self.peek(), Some(b'r' | b'V' | b'K' | b'R' | b'O')) {
                has_cv_or_ref = true;
                self.pos += 1;
            }
            let mut has_ctor_or_dtor = false;
            let mut first_comp: Option<&'a [u8]> = None;
            let mut second_comp: Option<&'a [u8]> = None;
            let mut comp_count = 0usize;
            let mut last_templated = false;
            loop {
                match self.peek()? {
                    b'E' => {
                        self.pos += 1;
                        break;
                    }
                    b'S' => {
                        self.parse_substitution()?;
                        comp_count += 1;
                        last_templated = false;
                    }
                    b'C' | b'D' => {
                        has_ctor_or_dtor = true;
                        comp_count += 1;
                        last_templated = false;
                        self.pos += 2;
                    }
                    b'I' => {
                        self.skip_template_args()?;
                        last_templated = true;
                    }
                    b'0'..=b'9' => {
                        let name = self.skip_source_name()?;
                        self.skip_abi_tags();
                        self.subs.push(ItaniumSlotKind::Int);
                        if comp_count == 0 {
                            first_comp = Some(name);
                        } else if comp_count == 1 {
                            second_comp = Some(name);
                        }
                        comp_count += 1;
                        last_templated = false;
                    }
                    _ => return None,
                }
            }
            let known_table_method = if comp_count == 2 && !last_templated {
                match (
                    first_comp,
                    second_comp.and_then(|s| std::str::from_utf8(s).ok()),
                ) {
                    (Some(b"_JNIEnv"), Some(name)) => {
                        jni_table_method_sig(&JNI_NATIVE_INTERFACE, name)
                            .map(|sig| (JniHandleKind::Env, sig))
                    }
                    (Some(b"_JavaVM"), Some(name)) => {
                        jni_table_method_sig(&JNI_INVOKE_INTERFACE, name)
                            .map(|sig| (JniHandleKind::Vm, sig))
                    }
                    _ => None,
                }
            } else {
                None
            };
            if let Some((handle, sig)) = known_table_method {
                let returns = match sig.ret {
                    None => JniReturn::Void,
                    Some(k) => JniReturn::Typed(k),
                };
                return Some(ItaniumJniEncoding {
                    is_member: true,
                    receiver_handle: Some(handle),
                    returns,
                });
            }
            if has_cv_or_ref || has_ctor_or_dtor {
                let receiver_handle = if comp_count == 2 && has_ctor_or_dtor {
                    match first_comp {
                        Some(b"_JNIEnv") => Some(JniHandleKind::Env),
                        Some(b"_JavaVM") => Some(JniHandleKind::Vm),
                        _ => None,
                    }
                } else {
                    None
                };
                let returns = if has_ctor_or_dtor {
                    JniReturn::Void
                } else {
                    JniReturn::Unknown
                };
                Some(ItaniumJniEncoding {
                    is_member: true,
                    receiver_handle,
                    returns,
                })
            } else {
                // `_ZN...E` without CV/ref/ctor/dtor can be either a namespace/static
                // function or a non-const member function: do not guess `this`.
                None
            }
        } else {
            self.skip_source_name()?;
            self.skip_abi_tags();
            if self.peek() == Some(b'I') {
                self.skip_template_args()?;
            }
            Some(ItaniumJniEncoding {
                is_member: false,
                receiver_handle: None,
                returns: JniReturn::Unknown,
            })
        }
    }

    fn parse_substitution(&mut self) -> Option<ItaniumSlotKind> {
        if self.take()? != b'S' {
            return None;
        }
        match self.peek()? {
            b't' => {
                self.pos += 1;
                if self.peek()?.is_ascii_digit() {
                    self.skip_source_name()?;
                } else {
                    self.skip_unqualified_name()?;
                }
                if self.peek() == Some(b'I') {
                    self.skip_template_args()?;
                }
                Some(ItaniumSlotKind::Int)
            }
            b'a' | b'b' | b's' | b'i' | b'o' | b'd' => {
                self.pos += 1;
                Some(ItaniumSlotKind::Int)
            }
            b'_' => {
                self.pos += 1;
                self.subs.first().copied()
            }
            _ => {
                let mut val = 0usize;
                while let Some(b) = self.peek() {
                    if b == b'_' {
                        self.pos += 1;
                        return self.subs.get(val + 1).copied();
                    }
                    let d = match b {
                        b'0'..=b'9' => usize::from(b - b'0'),
                        b'A'..=b'Z' => usize::from(b - b'A') + 10,
                        _ => return None,
                    };
                    val = val.checked_mul(36)?.checked_add(d)?;
                    self.pos += 1;
                }
                None
            }
        }
    }

    fn skip_unqualified_name(&mut self) -> Option<Option<JniHandleKind>> {
        if matches!(self.peek(), Some(b'0'..=b'9')) {
            let name = self.skip_source_name()?;
            self.skip_abi_tags();
            return Some(match name {
                b"_JNIEnv" => Some(JniHandleKind::Env),
                b"_JavaVM" => Some(JniHandleKind::Vm),
                _ => None,
            });
        }
        None
    }

    fn parse_type(&mut self) -> Option<ItaniumSlotKind> {
        match self.peek()? {
            b'v' => {
                self.pos += 1;
                Some(ItaniumSlotKind::Void)
            }
            b'f' | b'd' | b'e' => {
                self.pos += 1;
                Some(ItaniumSlotKind::Float)
            }
            b'b' | b'c' | b'a' | b'h' | b's' | b't' | b'i' | b'j' | b'l' | b'm' | b'x' | b'y'
            | b'w' => {
                self.pos += 1;
                Some(ItaniumSlotKind::Int)
            }
            b'D' => {
                self.pos += 2;
                Some(ItaniumSlotKind::Int)
            }
            b'P' => {
                self.pos += 1;
                let mut inner_const = false;
                while matches!(self.peek(), Some(b'K' | b'V' | b'r')) {
                    inner_const |= self.peek() == Some(b'K');
                    self.pos += 1;
                }
                let inner = self.parse_type()?;
                let kind = match inner {
                    ItaniumSlotKind::StructJniEnv => ItaniumSlotKind::PtrJniEnv,
                    ItaniumSlotKind::StructJavaVm => ItaniumSlotKind::PtrJavaVm,
                    _ => ItaniumSlotKind::Int,
                };
                let _ = inner_const;
                self.subs.push(kind);
                Some(kind)
            }
            b'R' | b'O' => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'K' | b'V' | b'r')) {
                    self.pos += 1;
                }
                let _ = self.parse_type()?;
                self.subs.push(ItaniumSlotKind::Int);
                Some(ItaniumSlotKind::Int)
            }
            b'K' | b'V' | b'r' => {
                self.pos += 1;
                let inner = self.parse_type()?;
                self.subs.push(inner);
                Some(inner)
            }
            b'S' => {
                let kind = self.parse_substitution()?;
                Some(kind)
            }
            b'0'..=b'9' => {
                let jni = self.skip_unqualified_name()?;
                if self.peek() == Some(b'I') {
                    self.skip_template_args()?;
                }
                let kind = match jni {
                    Some(JniHandleKind::Env) => ItaniumSlotKind::StructJniEnv,
                    Some(JniHandleKind::Vm) => ItaniumSlotKind::StructJavaVm,
                    None => ItaniumSlotKind::Int,
                };
                self.subs.push(kind);
                Some(kind)
            }
            b'N' => {
                self.pos += 1;
                while self.peek() != Some(b'E') {
                    if self.peek() == Some(b'S') {
                        self.parse_substitution()?;
                    } else if self.peek() == Some(b'I') {
                        self.skip_template_args()?;
                    } else if matches!(self.peek(), Some(b'0'..=b'9')) {
                        self.skip_source_name()?;
                        self.skip_abi_tags();
                    } else {
                        return None;
                    }
                }
                self.pos += 1;
                self.subs.push(ItaniumSlotKind::Int);
                Some(ItaniumSlotKind::Int)
            }
            _ => None,
        }
    }
}

fn parse_itanium_jni(symbol: &str) -> Option<JniFunctionSig> {
    let mut parser = ItaniumParser {
        input: symbol.as_bytes(),
        pos: 0,
        subs: Vec::new(),
    };
    let enc = parser.parse_encoding()?;
    let mut params = Vec::new();
    let mut saw_handle = false;
    match enc.receiver_handle {
        Some(JniHandleKind::Env) => {
            saw_handle = true;
            params.push(JniParamSlot::Typed(Some("env".to_owned()), p_jni_env!()));
        }
        Some(JniHandleKind::Vm) => {
            saw_handle = true;
            params.push(JniParamSlot::Typed(Some("vm".to_owned()), p_java_vm!()));
        }
        None if enc.is_member => params.push(JniParamSlot::SkipInt),
        None => {}
    }
    while parser.pos < parser.input.len() {
        if parser.peek() == Some(b'z') && parser.pos + 1 == parser.input.len() {
            break;
        }
        let kind = parser.parse_type()?;
        match kind {
            ItaniumSlotKind::Void => break,
            ItaniumSlotKind::PtrJniEnv => {
                saw_handle = true;
                params.push(JniParamSlot::Typed(Some("env".to_owned()), p_jni_env!()));
            }
            ItaniumSlotKind::PtrJavaVm => {
                saw_handle = true;
                params.push(JniParamSlot::Typed(Some("vm".to_owned()), p_java_vm!()));
            }
            ItaniumSlotKind::Int
            | ItaniumSlotKind::StructJniEnv
            | ItaniumSlotKind::StructJavaVm => {
                params.push(JniParamSlot::SkipInt);
            }
            ItaniumSlotKind::Float => params.push(JniParamSlot::SkipFloat),
        }
    }
    saw_handle.then_some(JniFunctionSig {
        symbol: symbol.to_owned(),
        params,
        returns: enc.returns,
        complete_params: false,
        descriptor: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jni_interface_tables_match_jni_spec_offsets_and_landmarks() {
        assert_eq!(JNI_NATIVE_INTERFACE.fields.len(), 233);
        assert_eq!(JNI_NATIVE_INTERFACE.size, 0x748);
        for (idx, f) in JNI_NATIVE_INTERFACE.fields.iter().enumerate() {
            assert_eq!(f.offset, (idx as u32) * 8, "slot {idx} ({})", f.name);
        }
        assert_eq!(JNI_INVOKE_INTERFACE.fields.len(), 8);
        assert_eq!(JNI_INVOKE_INTERFACE.size, 0x40);
        for (idx, f) in JNI_INVOKE_INTERFACE.fields.iter().enumerate() {
            assert_eq!(f.offset, (idx as u32) * 8, "vm slot {idx} ({})", f.name);
        }

        for i in 0..4 {
            assert!(native_method_at(i * 8).is_none());
        }
        for i in 0..3 {
            assert!(invoke_method_at(i * 8).is_none());
        }

        for (offset, expected) in [
            (0x020, "GetVersion"),
            (0x030, "FindClass"),
            (0x070, "ThrowNew"),
            (0x0f8, "GetObjectClass"),
            (0x108, "GetMethodID"),
            (0x2f0, "GetFieldID"),
            (0x388, "GetStaticMethodID"),
            (0x480, "GetStaticFieldID"),
            (0x538, "NewStringUTF"),
            (0x548, "GetStringUTFChars"),
            (0x550, "ReleaseStringUTFChars"),
            (0x580, "NewByteArray"),
            (0x5c0, "GetByteArrayElements"),
            (0x6b8, "RegisterNatives"),
            (0x6d8, "GetJavaVM"),
            (0x720, "ExceptionCheck"),
            (0x740, "GetObjectRefType"),
        ] {
            let sig = native_method_at(offset).unwrap_or_else(|| panic!("offset {offset:#x}"));
            assert_eq!(sig.name, expected);
        }

        for (offset, expected) in [
            (0x18, "DestroyJavaVM"),
            (0x20, "AttachCurrentThread"),
            (0x28, "DetachCurrentThread"),
            (0x30, "GetEnv"),
            (0x38, "AttachCurrentThreadAsDaemon"),
        ] {
            let sig = invoke_method_at(offset).unwrap_or_else(|| panic!("vm offset {offset:#x}"));
            assert_eq!(sig.name, expected);
        }
        assert!(native_method_at(0x748).is_none());
        assert!(native_method_at(0x31).is_none());
    }

    #[test]
    fn parses_java_exports_itanium_and_registered_methods() {
        let on_load = signature_for_symbol("JNI_OnLoad").unwrap();
        assert!(on_load.complete_params);
        assert_eq!(on_load.returns, JniReturn::Typed(JINT));
        assert_eq!(on_load.entry_handles(), vec![(0, JniHandleKind::Vm)]);

        let on_unload = signature_for_symbol("JNI_OnUnload").unwrap();
        assert!(on_unload.complete_params);
        assert_eq!(on_unload.returns, JniReturn::Void);

        let plain = signature_for_symbol("Java_com_example_Foo_bar").unwrap();
        assert!(!plain.complete_params);
        assert_eq!(plain.returns, JniReturn::Unknown);
        assert_eq!(plain.entry_handles(), vec![(0, JniHandleKind::Env)]);

        let overloaded =
            signature_for_symbol("Java_com_example_Foo_bar__Ljava_lang_String_2F_3BI").unwrap();
        assert!(overloaded.complete_params);
        assert_eq!(overloaded.float_param_count(), Some(1));
        assert_eq!(
            overloaded.param_classes(),
            Some(vec![
                ParamClass::Integer, // env
                ParamClass::Integer, // thiz
                ParamClass::Integer, // String
                ParamClass::Float,   // F
                ParamClass::Integer, // byte[]
                ParamClass::Integer, // I
            ])
        );

        let free_cpp = signature_for_symbol("_Z7helperFP7_JNIEnvfP8_jstring").unwrap();
        assert_eq!(free_cpp.entry_handles(), vec![(0, JniHandleKind::Env)]);

        let const_member = signature_for_symbol("_ZNK6Signer4signEP7_JNIEnvP7_jclass").unwrap();
        assert_eq!(const_member.entry_handles(), vec![(1, JniHandleKind::Env)]);

        // Unqualified `_ZN` could be namespace or non-const member; stays conservatively absent.
        assert!(signature_for_symbol("_ZN2ns4workEP7_JNIEnv").is_none());

        let reg = parse_registered_method("nativeSign", "([BFLjava/lang/String;)I").unwrap();
        assert!(reg.complete_params);
        assert_eq!(reg.returns, JniReturn::Typed(JINT));
        assert_eq!(reg.float_param_count(), Some(1));
        assert!(reg.returns_non_float());

        assert!(parse_registered_method("bad\0", "()V").is_none());
        assert!(parse_registered_method("badSig", "not_a_desc").is_none());
    }

    #[test]
    fn resolves_jni_env_cpp_wrappers_and_swig_or_unoverloaded_exports() {
        let call_obj =
            signature_for_symbol("_ZN7_JNIEnv16CallObjectMethodEP8_jobjectP10_jmethodIDz").unwrap();
        assert!(call_obj.returns_non_float());
        assert_eq!(call_obj.entry_handles(), vec![(0, JniHandleKind::Env)]);
        assert_eq!(call_obj.float_param_count(), None);

        let call_flt =
            signature_for_symbol("_ZN7_JNIEnv15CallFloatMethodEP8_jobjectP10_jmethodIDz").unwrap();
        assert!(!call_flt.returns_non_float());

        assert!(is_swig_jni_void_setter(
            "Java_com_example_ModJNI_Float2_1x_1set"
        ));
        assert!(!is_swig_jni_void_setter("Java_com_example_Foo_bar"));

        assert_eq!(
            unoverloaded_jni_param_classes("Java_com_example_Foo_setScale", 2, 2),
            Some(vec![
                ParamClass::Integer,
                ParamClass::Integer,
                ParamClass::Float,
                ParamClass::Float,
            ])
        );
        assert_eq!(
            unoverloaded_jni_param_classes("Java_com_example_ModJNI_Float2_1x_1set", 3, 1),
            Some(vec![
                ParamClass::Integer,
                ParamClass::Integer,
                ParamClass::Integer,
                ParamClass::Float,
            ])
        );
        assert_eq!(
            unoverloaded_jni_param_classes("Java_com_example_Foo_ambiguous", 3, 1),
            None
        );
    }
}
