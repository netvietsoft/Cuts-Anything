using System.Buffers.Binary;
using System.Globalization;
using System.Reflection;
using System.Reflection.Emit;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;

if (args.Length != 1 && args.Length != 2)
    throw new ArgumentException("Usage: Verifier <local ObjectFixture.dll> [saved-rows.json]");

string fixturePath = Path.GetFullPath(args[0]);
byte[] fixtureBytes = File.ReadAllBytes(fixturePath);
string fixtureSha = Convert.ToHexString(fixtureBytes.AsSpan().IsEmpty
    ? throw new BadImageFormatException("Empty runtime fixture")
    : SHA256.HashData(fixtureBytes)).ToLowerInvariant();
Type fixture = Assembly.LoadFile(fixturePath).GetType("Fixture", throwOnError: true)!;
MethodInfo[] originals = fixture.GetMethods(BindingFlags.Static | BindingFlags.Public | BindingFlags.DeclaredOnly);
if (args.Length == 1)
{
    Console.WriteLine(JsonSerializer.Serialize(new
    {
        binary_id = fixtureSha,
        methods = originals.Select(method => new { name = method.Name, token = method.MetadataToken })
    }));
    return;
}

var opcodes = typeof(OpCodes).GetFields(BindingFlags.Public | BindingFlags.Static)
    .Where(field => field.FieldType == typeof(OpCode))
    .Select(field => (OpCode)field.GetValue(null)!)
    .ToDictionary(opcode => opcode.Name!);
var covered = new SortedDictionary<string, int>();
var tokenTables = new SortedDictionary<string, int>();
using var saved = JsonDocument.Parse(File.ReadAllBytes(args[1]));
var reports = new List<object>();
foreach (MethodInfo source in originals)
{
    JsonElement record = saved.RootElement.GetProperty(source.Name);
    JsonElement artifact = record.GetProperty("artifact");
    JsonElement lines = record.GetProperty("lines");
    var body = source.GetMethodBody()!;
    byte[] code = body.GetILAsByteArray()!;
    JsonElement locations = artifact.GetProperty("source");
    int codeOffset = locations.GetProperty("code_file_offset").GetInt32();
    Require(artifact.GetProperty("binary_id").GetString() == fixtureSha &&
        artifact.GetProperty("token").GetInt32() == source.MetadataToken &&
        artifact.GetProperty("schema_version").GetInt32() >= 3 &&
        artifact.GetProperty("status").GetString() == "complete" &&
        artifact.GetProperty("line_count").GetInt32() == lines.GetArrayLength() &&
        artifact.GetProperty("decoded_bytes").GetInt32() == code.Length &&
        locations.GetProperty("code_size").GetInt32() == code.Length &&
        locations.GetProperty("max_stack").GetInt32() == body.MaxStackSize &&
        body.LocalVariables.Count == 0 && body.ExceptionHandlingClauses.Count == 0 &&
        fixtureBytes.AsSpan(codeOffset, code.Length).SequenceEqual(code), source.Name + " invalid body evidence");

    var replay = new DynamicMethod(source.Name + "_Replay", source.ReturnType,
        source.GetParameters().Select(parameter => parameter.ParameterType).ToArray(), source.Module, true);
    ILGenerator emit = replay.GetILGenerator();
    int depth = 0;
    int offset = 0;
    foreach (JsonElement row in lines.EnumerateArray())
    {
        int width = row.GetProperty("size").GetInt32();
        ReadOnlySpan<byte> bytes = code.AsSpan(offset, width);
        string prefix = $"IL_{offset:x4}: ";
        string rendered = row.GetProperty("text").GetString()!;
        Require(row.GetProperty("il_offset").GetInt32() == offset &&
            row.GetProperty("file_offset").GetInt32() == codeOffset + offset &&
            row.GetProperty("opcode").GetInt32() == (bytes[0] == 0xfe ? 0xfe00 | bytes[1] : bytes[0]) &&
            row.GetProperty("bytes_hex").GetString() == Convert.ToHexString(bytes).ToLowerInvariant() &&
            rendered.StartsWith(prefix, StringComparison.Ordinal) &&
            row.GetProperty("stack_before").GetInt32() == depth, source.Name + " invalid row evidence");

        string text = rendered[prefix.Length..];
        string parsedOpcode = Emit(source, emit, text, bytes, ref depth);
        Require(row.GetProperty("mnemonic").GetString() == parsedOpcode &&
            row.GetProperty("opcode").GetInt32() == unchecked((ushort)opcodes[parsedOpcode].Value) &&
            row.GetProperty("stack_after").GetInt32() == depth, source.Name + " invalid rendered operation: " + text);
        covered[parsedOpcode] = covered.GetValueOrDefault(parsedOpcode) + 1;
        offset += width;
    }
    Require(offset == code.Length && depth == 0, source.Name + " incomplete replay");

    foreach (object?[] inputs in Cases(source.Name))
    {
        object?[] baselineArgs = CloneInputs(inputs);
        object?[] replayArgs = CloneInputs(inputs);
        Outcome baseline = Invoke(source, baselineArgs);
        Outcome result = Invoke(replay, replayArgs);
        string expected = JsonSerializer.Serialize(baseline);
        Require(expected == JsonSerializer.Serialize(result), $"{source.Name}: expected {expected}, received {JsonSerializer.Serialize(result)}");
        reports.Add(new { method = source.Name, inputs = Arguments(inputs), outcome = baseline });
    }
}

Console.WriteLine(JsonSerializer.Serialize(new
{
    fixture_sha256 = fixtureSha,
    methods = originals.Length,
    instructions = covered.Values.Sum(),
    opcode_counts = covered,
    token_counts_by_table = tokenTables,
    runtime_cases = reports.Count,
    cases = reports
}, new JsonSerializerOptions { WriteIndented = true, PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower }));

string Emit(MethodInfo source, ILGenerator gen, string text, ReadOnlySpan<byte> evidence, ref int depth)
{
    Match special = Regex.Match(text, @"^(?:s(?<dest>\d+) = s(?<dup>\d+)|discard s(?<discard>\d+)|return(?: s(?<ret>\d+))?)$");
    if (special.Success)
    {
        if (special.Groups["dup"].Success)
        {
            Require(Slot(special, "dup") == depth - 1 && Slot(special, "dest") == depth, text);
            gen.Emit(OpCodes.Dup);
            depth++;
            return "dup";
        }
        if (special.Groups["discard"].Success)
        {
            Require(Slot(special, "discard") == --depth, text);
            gen.Emit(OpCodes.Pop);
            return "pop";
        }
        int returns = source.ReturnType == typeof(void) ? 0 : 1;
        Require(depth == returns && (returns == 0 ? !special.Groups["ret"].Success : Slot(special, "ret") == 0), text);
        gen.Emit(OpCodes.Ret);
        depth = 0;
        return "ret";
    }

    Match call = Regex.Match(text, @"^(?:s(?<dest>\d+) = )?cil\.(?<name>[a-z][a-z0-9.]+)\((?<args>[^()]*)\)$");
    Require(call.Success, "Unhandled pseudocode: " + text);
    string name = call.Groups["name"].Value;
    OpCode opcode = opcodes[name];
    string[] operands = call.Groups["args"].Length == 0 ? [] : call.Groups["args"].Value.Split(", ");
    int pops;
    int pushes;
    if (operands.Length > 0 && operands[0].StartsWith("0x", StringComparison.Ordinal))
    {
        int token = int.Parse(operands[0].AsSpan(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture);
        Require(evidence.Length == opcode.Size + sizeof(int) &&
            BinaryPrimitives.ReadInt32LittleEndian(evidence[opcode.Size..]) == token, "Token bytes disagree: " + text);
        string table = $"0x{token >> 24:x2}";
        tokenTables[table] = tokenTables.GetValueOrDefault(table) + 1;
        operands = operands[1..];
        if (opcode.OperandType == OperandType.InlineMethod)
        {
            var target = (MethodInfo)source.Module.ResolveMethod(token)!;
            bool pointer = opcode == OpCodes.Ldftn || opcode == OpCodes.Ldvirtftn;
            pops = pointer ? (opcode == OpCodes.Ldvirtftn ? 1 : 0) : target.GetParameters().Length + (target.IsStatic ? 0 : 1);
            pushes = pointer || target.ReturnType != typeof(void) ? 1 : 0;
            gen.Emit(opcode, target);
        }
        else
        {
            Require(opcode.OperandType is OperandType.InlineType or OperandType.InlineTok, text);
            pops = StackSlots(opcode.StackBehaviourPop);
            pushes = StackSlots(opcode.StackBehaviourPush);
            gen.Emit(opcode, source.Module.ResolveType(token));
        }
    }
    else if (name.StartsWith("ldarg.", StringComparison.Ordinal))
    {
        Require(name.Length == 7 && operands is [var argument] && argument == $"arg[{name[^1]}]", text);
        gen.Emit(opcode);
        operands = [];
        pops = 0;
        pushes = 1;
    }
    else if (name.StartsWith("ldc.i4.", StringComparison.Ordinal))
    {
        Require(operands.Length == 1, text);
        int value = int.Parse(operands[0], CultureInfo.InvariantCulture);
        if (opcode == OpCodes.Ldc_I4_S)
        {
            Require(evidence.Length == 2 && unchecked((sbyte)evidence[1]) == value, text);
            gen.Emit(opcode, checked((sbyte)value));
        }
        else
        {
            Require(value == (opcode == OpCodes.Ldc_I4_M1 ? -1 : name[^1] - '0'), text);
            gen.Emit(opcode);
        }
        operands = [];
        pops = 0;
        pushes = 1;
    }
    else
    {
        Require(opcode.OperandType == OperandType.InlineNone && evidence.Length == opcode.Size, text);
        pops = StackSlots(opcode.StackBehaviourPop);
        pushes = StackSlots(opcode.StackBehaviourPush);
        gen.Emit(opcode);
    }

    int first = depth - pops;
    Require(first >= 0 && operands.SequenceEqual(Enumerable.Range(first, pops).Select(slot => $"s{slot}")), "Disordered slots: " + text);
    Require(pushes == 0 ? !call.Groups["dest"].Success : pushes == 1 && Slot(call, "dest") == first, "Wrong result slot: " + text);
    depth = first + pushes;
    return name;
}

static int Slot(Match match, string group) => int.Parse(match.Groups[group].Value, CultureInfo.InvariantCulture);

static int StackSlots(StackBehaviour behavior) => behavior switch
{
    StackBehaviour.Pop0 or StackBehaviour.Push0 => 0,
    StackBehaviour.Varpop or StackBehaviour.Varpush => throw new InvalidOperationException($"Variable stack effect {behavior}"),
    _ => behavior.ToString().Count(character => character == '_') + 1
};

static void Require(bool criterion, string message)
{
    if (!criterion)
        throw new InvalidOperationException(message);
}

static object?[][] Cases(string name) => name switch
{
    "TokenSize" or "TypeToken" => [[]],
    "BoxRoundTrip" or "ArrayRoundTrip" or "ClosedGeneric" => [[-17], [0], [int.MaxValue]],
    "UnboxValue" => [[-321], ["text"], [null]],
    "Cast" => [["hello"], [null], [42]],
    "TestArray" => [[new[] { 6, 2 }], ["text"], [null]],
    "ArrayLength" => [[0], [19], [-1]],
    "ArrayIndex" => [[new[] { 2, 4 }, 1], [new[] { 2, 4 }, -1], [null, 0]],
    "ArrayStore" => [[new[] { "before" }, "new"], [new[] { "before" }, 42], [new[] { "before" }, null]],
    "CopyAndClear" => [[new[] { 4, 8, 15 }], [new[] { -8, 1, 2 }], [new[] { 4, 5 }]],
    "StoreIndirect" => [[new[] { 3, 5 }, -100], [Array.Empty<int>(), 11]],
    "Throw" => [[new ArgumentException("fixture")], [null]],
    _ => throw new InvalidOperationException("No cases for " + name)
};

static object?[] CloneInputs(object?[] inputs) => inputs.Select(item => item switch
{
    Array array => array.Clone(),
    ArgumentException error => new ArgumentException(error.Message),
    _ => item
}).ToArray();

static object?[] Arguments(object?[] inputs) => inputs.Select(item => item is Exception error
    ? (object)new { type = error.GetType().FullName, error.Message }
    : item).ToArray();

static Outcome Invoke(MethodInfo method, object?[] inputs)
{
    try
    {
        return new Outcome(method.Invoke(null, inputs), null, Arguments(inputs));
    }
    catch (TargetInvocationException wrapper) when (wrapper.InnerException is Exception error)
    {
        if (error is InvalidProgramException)
            throw new InvalidOperationException(method.Name + " contains invalid IL", error);
        return new Outcome(null, error.GetType().FullName, Arguments(inputs));
    }
}

record Outcome(object? Value, string? Exception, object?[] Arguments);
