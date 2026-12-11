import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.AddressSet;
import java.util.HexFormat;

public class SelectedLibm extends GhidraScript {
  public void run() throws Exception {
    var address = toAddr("fffffe0007f98000");
    var body = new AddressSet(address, address.add(11));
    var memory = currentProgram.getMemory();
    if (!memory.contains(address) || !memory.contains(address.add(11)))
      throw new IllegalStateException("Target bytes are unmapped");
    println("LIBM_IMPORT " + currentProgram.getExecutableFormat() + " " + currentProgram.getLanguageID() + " block=" + memory.getBlock(address).getName());
    println("LIBM_BEFORE function=" + getFunctionAt(address));
    var dis = new DisassembleCommand(address, body, true);
    if (!dis.applyTo(currentProgram, monitor)) throw new IllegalStateException(dis.getStatusMsg());
    var function = getFunctionAt(address);
    if (function == null) function = currentProgram.getFunctionManager().createFunction(null, address, body, ghidra.program.model.symbol.SourceType.USER_DEFINED);
    println("LIBM_FUNCTION " + function.getEntryPoint() + " " + function.getBody());
    var instructions = currentProgram.getListing().getInstructions(body, true);
    while (instructions.hasNext()) {
      var instruction = instructions.next();
      var bytes = instruction.getBytes();
      var offsets = new StringBuilder();
      for (int i = 0; i < bytes.length; i++) {
        var source = memory.getAddressSourceInfo(instruction.getAddress().add(i));
        offsets.append(source == null || source.getFileOffset() < 0 ? " ?" : " 0x" + Long.toHexString(source.getFileOffset()));
      }
      println("LIBM_INSTRUCTION " + instruction.getAddress() + " " + HexFormat.of().formatHex(bytes) + offsets + " " + instruction);
    }
    var decompiler = new DecompInterface();
    try {
      if (!decompiler.openProgram(currentProgram)) throw new IllegalStateException("openProgram failed");
      var result = decompiler.decompileFunction(function, 30, monitor);
      if (!result.decompileCompleted() || result.getDecompiledFunction() == null) throw new IllegalStateException(result.getErrorMessage());
      println("LIBM_PSEUDOCODE " + result.getDecompiledFunction().getC());
    } finally { decompiler.dispose(); }
  }
}
