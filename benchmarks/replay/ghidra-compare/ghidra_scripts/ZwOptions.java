// Pre-script for the speed-tuned Ghidra configuration: turns off the analyzers named in the
// script arguments (each argument is one analyzer name exactly as Ghidra lists it).
// @category cuts
import java.util.Map;

import ghidra.app.script.GhidraScript;

public class ZwOptions extends GhidraScript {
	@Override
	protected void run() throws Exception {
		Map<String, String> current = getCurrentAnalysisOptionsAndValues(currentProgram);
		for (String name : getScriptArgs()) {
			if (!current.containsKey(name)) {
				println("ZWOPTIONS unknown analyzer: " + name);
				continue;
			}
			setAnalysisOption(currentProgram, name, "false");
			println("ZWOPTIONS disabled: " + name + " (was " + current.get(name) + ")");
		}
	}
}
