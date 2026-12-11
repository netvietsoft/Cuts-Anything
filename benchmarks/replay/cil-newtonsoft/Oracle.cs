using System.Buffers.Binary;
using System.Reflection;
using System.Reflection.Emit;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using System.Security.Cryptography;
using System.Text.Json;

if (args.Length != 2)
{
    Console.Error.WriteLine("Usage: Oracle <assembly-file> <oracle-json>");
    return 2;
}

byte[] image = File.ReadAllBytes(args[0]);
using var pe = new PEReader(new MemoryStream(image, writable: false));
MetadataReader metadata = pe.GetMetadataReader(MetadataReaderOptions.None);
Dictionary<ushort, OpCode> opcodes = typeof(OpCodes)
    .GetFields(BindingFlags.Public | BindingFlags.Static)
    .Where(field => field.FieldType == typeof(OpCode))
    .Select(field => (OpCode)field.GetValue(null)!)
    .Where(opcode => opcode.OpCodeType != OpCodeType.Nternal)
    .ToDictionary(opcode => unchecked((ushort)opcode.Value));

string TypeName(TypeDefinitionHandle handle)
{
    TypeDefinition type = metadata.GetTypeDefinition(handle);
    string name = metadata.GetString(type.Name);
    TypeDefinitionHandle declaringType = type.GetDeclaringType();
    if (!declaringType.IsNil)
        return TypeName(declaringType) + "+" + name;
    string ns = metadata.GetString(type.Namespace);
    return ns.Length == 0 ? name : ns + "." + name;
}

int RvaToFileOffset(int rva)
{
    foreach (SectionHeader section in pe.PEHeaders.SectionHeaders)
    {
        long delta = (long)rva - section.VirtualAddress;
        if (delta >= 0 && delta < section.SizeOfRawData)
            return checked(section.PointerToRawData + (int)delta);
    }
    throw new BadImageFormatException($"RVA 0x{rva:X} lacks a file span");
}

List<Instruction> DecodeInstructions(byte[] code)
{
    var instructions = new List<Instruction>();
    int cursor = 0;
    while (cursor < code.Length)
    {
        int start = cursor;
        ushort value = code[cursor++];
        if (value == 0xFE)
        {
            if (cursor == code.Length)
                throw new BadImageFormatException($"Truncated opcode at IL_{start:X4}");
            value = (ushort)(0xFE00 | code[cursor++]);
        }
        if (!opcodes.TryGetValue(value, out OpCode opcode))
            throw new BadImageFormatException($"Unknown opcode 0x{value:X} at IL_{start:X4}");

        int operandSize = opcode.OperandType switch
        {
            OperandType.InlineNone => 0,
            OperandType.ShortInlineBrTarget or OperandType.ShortInlineI or OperandType.ShortInlineVar => 1,
            OperandType.InlineVar => 2,
            OperandType.InlineBrTarget or OperandType.InlineField or OperandType.InlineI or
                OperandType.InlineMethod or OperandType.InlineSig or OperandType.InlineString or
                OperandType.InlineTok or OperandType.InlineType or OperandType.ShortInlineR => 4,
            OperandType.InlineI8 or OperandType.InlineR => 8,
            OperandType.InlineSwitch => SwitchOperandSize(code.AsSpan(cursor)),
            _ => throw new BadImageFormatException($"Unsupported operand type {opcode.OperandType}")
        };

        if (operandSize > code.Length - cursor)
            throw new BadImageFormatException($"Truncated {opcode.Name} operand at IL_{start:X4}");
        cursor += operandSize;
        instructions.Add(new Instruction(start, opcode.Name!, Hex(code.AsSpan(start, cursor - start))));
    }
    return instructions;
}

static int SwitchOperandSize(ReadOnlySpan<byte> remainder)
{
    if (remainder.Length < sizeof(uint))
        throw new BadImageFormatException("Truncated switch count");
    uint count = BinaryPrimitives.ReadUInt32LittleEndian(remainder);
    if (count > (remainder.Length - sizeof(uint)) / sizeof(int))
        throw new BadImageFormatException("Truncated switch targets");
    return sizeof(uint) + (int)count * sizeof(int);
}

static string Hex(ReadOnlySpan<byte> bytes) => Convert.ToHexString(bytes).ToLowerInvariant();

Body ReadBody(int rva)
{
    MethodBodyBlock block = pe.GetMethodBody(rva);
    int fileOffset = RvaToFileOffset(rva);
    int headerSize = (image[fileOffset] & 3) switch
    {
        2 => 1,
        3 => (image[fileOffset + 1] >> 4) * sizeof(uint),
        _ => throw new BadImageFormatException($"Invalid method header at RVA 0x{rva:X}")
    };
    int codeOffset = checked(fileOffset + headerSize);
    byte[] code = block.GetILBytes() ?? throw new BadImageFormatException("Missing method IL");
    if (!image.AsSpan(codeOffset, code.Length).SequenceEqual(code))
        throw new BadImageFormatException($"IL/file span disagreement at RVA 0x{rva:X}");

    var regions = block.ExceptionRegions.Select(region => new Region(
        region.Kind.ToString().ToLowerInvariant(), region.TryOffset, region.TryLength,
        region.HandlerOffset, region.HandlerLength,
        region.Kind == ExceptionRegionKind.Filter ? region.FilterOffset : null,
        region.Kind == ExceptionRegionKind.Catch ? MetadataTokens.GetToken(region.CatchType) : null
    )).ToList();
    return new Body(fileOffset, block.Size, Hex(image.AsSpan(fileOffset, headerSize)),
        checked(rva + headerSize), codeOffset, Hex(code), block.MaxStack,
        block.LocalVariablesInitialized,
        block.LocalSignature.IsNil ? null : MetadataTokens.GetToken(block.LocalSignature),
        DecodeInstructions(code), regions);
}

var report = new
{
    Schema = "cuts.cil.oracle.v1",
    InputSha256 = Hex(SHA256.HashData(image)),
    Methods = metadata.MethodDefinitions.Select(handle =>
    {
        MethodDefinition method = metadata.GetMethodDefinition(handle);
        int rva = method.RelativeVirtualAddress;
        if (rva != 0 && (method.ImplAttributes & MethodImplAttributes.CodeTypeMask) != MethodImplAttributes.IL)
            throw new BadImageFormatException($"Non-CIL body at RVA 0x{rva:X}");
        return new
        {
            Token = MetadataTokens.GetToken(handle),
            Type = TypeName(method.GetDeclaringType()),
            Name = metadata.GetString(method.Name),
            Rva = rva,
            Body = rva == 0 ? null : ReadBody(rva)
        };
    }).ToList()
};
using var output = new FileStream(args[1], FileMode.Create, FileAccess.Write);
var options = new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower };
JsonSerializer.Serialize(output, report, options);
return 0;

record Instruction(int Offset, string Opcode, string Bytes);
record Region(string Kind, int TryOffset, int TryLength, int HandlerOffset, int HandlerLength,
    int? FilterOffset, int? CatchToken);
record Body(int FileOffset, int Size, string HeaderHex, int CodeRva, int CodeFileOffset, string CodeHex,
    int MaxStack, bool LocalsInitialized, int? LocalSignatureToken, List<Instruction> Instructions,
    List<Region> ExceptionRegions);
