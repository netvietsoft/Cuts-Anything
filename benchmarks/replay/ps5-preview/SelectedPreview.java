import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import java.util.HexFormat;

public class SelectedPreview extends GhidraScript {
    @Override
    public void run() throws Exception {
        var address = toAddr("7110");
        var function = getFunctionAt(address);
        if (function == null) {
            throw new IllegalStateException("Analysis did not discover a function at " + address);
        }

        var memory = currentProgram.getMemory();
        var instructions = currentProgram.getListing().getInstructions(function.getBody(), true);
        while (instructions.hasNext()) {
            var instruction = instructions.next();
            var start = instruction.getAddress();
            var bytes = instruction.getBytes();
            var offsets = new JsonArray();
            for (int index = 0; index < bytes.length; index++) {
                var source = memory.getAddressSourceInfo(start.add(index));
                offsets.add(source == null || source.getFileOffset() < 0
                    ? null : hex(source.getFileOffset()));
            }
            var row = new JsonObject();
            row.addProperty("address", hex(start.getOffset()));
            row.addProperty("size", hex(bytes.length));
            row.addProperty("bytes", HexFormat.of().formatHex(bytes));
            row.add("file_offsets", offsets);
            println("PS5_PREVIEW_INSTRUCTION " + row);
        }

        var decompiler = new DecompInterface();
        var completion = new JsonObject();
        try {
            if (!decompiler.openProgram(currentProgram)) {
                throw new IllegalStateException("Could not open the imported ELF in the decompiler");
            }
            var result = decompiler.decompileFunction(function, 30, monitor);
            if (!result.decompileCompleted() || result.getDecompiledFunction() == null) {
                throw new IllegalStateException("Decompilation failed: " + result.getErrorMessage());
            }
            completion.addProperty("entry", hex(function.getEntryPoint().getOffset()));
            completion.addProperty("pseudocode", result.getDecompiledFunction().getC());
        } finally {
            decompiler.dispose();
        }
        println("PS5_PREVIEW_COMPLETE " + completion);
    }

    private static String hex(long value) {
        return "0x" + Long.toHexString(value);
    }
}
