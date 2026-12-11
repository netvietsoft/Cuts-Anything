import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HexFormat;

public class WholeExport extends GhidraScript {
    public void run() throws Exception {
        export(currentProgram, Path.of(getScriptArgs()[0]), monitor, this::println);
    }
    public static void export(ghidra.program.model.listing.Program currentProgram, Path out,
            ghidra.util.task.TaskMonitor monitor, java.util.function.Consumer<String> say) throws Exception {
        Files.createDirectories(out);
        var memory = currentProgram.getMemory();
        var listing = currentProgram.getListing();
        var executable = new AddressSet();
        for (var block : memory.getBlocks()) {
            if (block.isExecute() && block.isInitialized()) {
                executable.add(block.getStart(), block.getEnd());
            }
        }
        var decoded = new AddressSet();
        try (var rows = new PrintWriter(Files.newBufferedWriter(out.resolve("instructions.tsv")))) {
            rows.println("address\twidth\traw_hex\tfile_offset\tfunction_entry\tdisassembly");
            for (var it = listing.getInstructions(executable, true); it.hasNext();) {
                var insn = it.next();
                decoded.add(insn.getMinAddress(), insn.getMaxAddress());
                var bytes = insn.getBytes();
                var address = insn.getAddress();
                var source = memory.getAddressSourceInfo(address);
                var owner = currentProgram.getFunctionManager().getFunctionContaining(address);
                rows.printf("%x\t%d\t%s\t%d\t%s\t%s%n", address.getOffset(), insn.getLength(),
                    HexFormat.of().formatHex(bytes), source == null ? -1 : source.getFileOffset(),
                    owner == null ? "" : addr(owner.getEntryPoint()), insn);
            }
        }
        try (var rows = new PrintWriter(Files.newBufferedWriter(out.resolve("ranges.tsv")))) {
            rows.println("state\tfirst_address\tlast_address_inclusive\tfirst_file_offset");
            ranges(currentProgram, rows, "decoded", decoded);
            ranges(currentProgram, rows, "unexplored", executable.subtract(decoded));
        }
        var decompiler = new DecompInterface();
        try (var rows = new PrintWriter(Files.newBufferedWriter(out.resolve("functions.tsv")));
             var bodies = new PrintWriter(Files.newBufferedWriter(out.resolve("bodies.tsv")))) {
            rows.println("entry\tname\tstate\tdiagnostic");
            bodies.println("entry\tfirst_address\tlast_address_inclusive");
            if (!decompiler.openProgram(currentProgram)) throw new IllegalStateException("Could not open decompiler");
            boolean first = true;
            for (var it = currentProgram.getFunctionManager().getFunctions(true); it.hasNext();) {
                var function = it.next();
                var entry = addr(function.getEntryPoint());
                for (var range : function.getBody().getAddressRanges()) {
                    bodies.printf("%s\t%s\t%s%n", entry, addr(range.getMinAddress()), addr(range.getMaxAddress()));
                }
                var result = decompiler.decompileFunction(function, 60, monitor);
                var state = "failed";
                if (result.decompileCompleted() && result.getDecompiledFunction() != null) {
                    Files.writeString(out.resolve(entry + ".c"), result.getDecompiledFunction().getC());
                    state = "complete";
                    if (first) {
                        say.accept("BENCH_FIRST " + entry);
                        first = false;
                    }
                } else if (result.isTimedOut()) {
                    state = "timeout";
                }
                rows.printf("%s\t%s\t%s\t%s%n", entry, function.getName(), state,
                    result.getErrorMessage().replaceAll("[\\t\\r\\n]+", " "));
            }
        } finally {
            decompiler.dispose();
        }
        say.accept("BENCH_EXPORT");
    }
    private static String addr(Address address) {
        return Long.toHexString(address.getOffset());
    }
    private static void ranges(ghidra.program.model.listing.Program currentProgram, PrintWriter rows, String state, AddressSet set) {
        for (var range : set.getAddressRanges()) {
            var source = currentProgram.getMemory().getAddressSourceInfo(range.getMinAddress());
            rows.printf("%s\t%s\t%s\t%d%n", state, addr(range.getMinAddress()), addr(range.getMaxAddress()),
                source == null ? -1 : source.getFileOffset());
        }
    }
}
