import ghidra.app.script.GhidraScript;

public class LibmImportInfo extends GhidraScript {
    @Override
    public void run() throws Exception {
        var target = toAddr("fffffe0007f98000");
        var memory = currentProgram.getMemory();
        println("LIBM_IMPORT " + currentProgram.getExecutableFormat() + " "
            + currentProgram.getLanguageID() + " blocks=" + memory.getBlocks().length
            + " image_base=" + currentProgram.getImageBase()
            + " libm_entry_mapped=" + memory.contains(target)
            + " functions=" + currentProgram.getFunctionManager().getFunctionCount());
        for (var block : memory.getBlocks()) {
            if (block.getName().toLowerCase().contains("libm") || block.contains(target)) {
                println("LIBM_BLOCK " + block.getName() + " "
                    + block.getStart() + " " + block.getEnd());
            }
        }
    }
}
