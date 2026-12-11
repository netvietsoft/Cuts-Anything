.assembly extern mscorlib {}
.assembly ObjectFixture {}
.module ObjectFixture.dll

.class public auto ansi abstract sealed Fixture extends [mscorlib]System.Object
{
  .method public static int32 TokenSize() cil managed {
    .maxstack 1
    sizeof [mscorlib]System.Int32
    ret
  }
  .method public static bool TypeToken() cil managed {
    .maxstack 2
    ldtoken int32[]
    call class [mscorlib]System.Type [mscorlib]System.Type::GetTypeFromHandle(valuetype [mscorlib]System.RuntimeTypeHandle)
    callvirt instance bool [mscorlib]System.Type::get_IsArray()
    ret
  }
  .method public static int32 BoxRoundTrip(int32 n) cil managed {
    .maxstack 1
    ldarg.0
    box [mscorlib]System.Int32
    unbox [mscorlib]System.Int32
    ldind.i4
    ret
  }
  .method public static int32 UnboxValue(object item) cil managed {
    .maxstack 1
    ldarg.0
    unbox.any [mscorlib]System.Int32
    ret
  }
  .method public static string Cast(object item) cil managed {
    .maxstack 1
    ldarg.0
    castclass [mscorlib]System.String
    ret
  }
  .method public static int32[] TestArray(object item) cil managed {
    .maxstack 1
    ldarg.0
    isinst int32[]
    ret
  }
  .method public static int32 ArrayRoundTrip(int32 n) cil managed {
    .maxstack 4
    ldc.i4.1
    newarr [mscorlib]System.Int32
    dup
    ldc.i4.0
    ldarg.0
    stelem [mscorlib]System.Int32
    ldc.i4.0
    ldelem [mscorlib]System.Int32
    ret
  }
  .method public static int32 ArrayLength(int32 length) cil managed {
    .maxstack 1
    ldarg.0
    newarr [mscorlib]System.Int32
    ldlen
    conv.i4
    ret
  }
  .method public static int32 ArrayIndex(int32[] values, int32 i) cil managed {
    .maxstack 2
    ldarg.0
    ldarg.1
    ldelem.i4
    ret
  }
  .method public static int32 ArrayStore(string[] values, object item) cil managed {
    .maxstack 3
    ldarg.0
    ldc.i4.0
    ldarg.1
    stelem.ref
    ldarg.0
    ldc.i4.0
    ldelem.ref
    callvirt instance int32 [mscorlib]System.String::get_Length()
    ret
  }
  .method public static int32 CopyAndClear(int32[] values) cil managed {
    .maxstack 3
    ldarg.0
    ldc.i4.2
    ldelema [mscorlib]System.Int32
    ldarg.0
    ldc.i4.0
    ldelema [mscorlib]System.Int32
    cpobj [mscorlib]System.Int32
    ldarg.0
    ldc.i4.0
    ldelema [mscorlib]System.Int32
    initobj [mscorlib]System.Int32
    ldarg.0
    ldc.i4.1
    ldelema [mscorlib]System.Int32
    ldc.i4.s 17
    stobj [mscorlib]System.Int32
    ldarg.0
    ldc.i4.1
    ldelema [mscorlib]System.Int32
    ldobj [mscorlib]System.Int32
    ldarg.0
    ldc.i4.2
    ldelem.i4
    add
    ret
  }
  .method public static int32 StoreIndirect(int32[] values, int32 n) cil managed {
    .maxstack 2
    ldarg.0
    ldc.i4.0
    ldelema [mscorlib]System.Int32
    ldarg.1
    stind.i4
    ldarg.0
    ldc.i4.0
    ldelem.i4
    ret
  }
  .method public static void Throw(class [mscorlib]System.Exception item) cil managed {
    .maxstack 1
    ldarg.0
    throw
  }
  .method private static !!T Identity<T>(!!T item) cil managed {
    .maxstack 1
    ldarg.0
    ret
  }
  .method public static int32 ClosedGeneric(int32 n) cil managed {
    .maxstack 1
    ldarg.0
    call !!0 Fixture::Identity<int32>(!!0)
    ret
  }
}
