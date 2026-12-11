// Headless post-script for the pseudocode scorecard's frozen Ghidra reference set.
// Run once per input on a saved, analysed project (-process <name> -noanalysis -readOnly):
//   sample <delta_hex> <seed> <count> <input_name> <out.json> [extra_file_va_hex ...]
// Picks <count> functions deterministically: every non-external, non-thunk function whose body is
// 16..8192 addresses, ranked by SHA-256 of "scorecard:<seed>:<input_name>:<entry file VA hex>"
// (lowest first). Extra addresses (the task functions) are decompiled too. Decompiles each with the
// default options and timeout and writes one JSON object: {"functions": [{entry, name, body, status, c}]}.
// delta is Ghidra's image base minus the file's own base (0x100000 for the PIE ELF, else 0).
// @category cuts
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;

import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;

public class ZwScore extends GhidraScript {
	private static String q(String s) {
		StringBuilder b = new StringBuilder("\"");
		for (char c : s.toCharArray()) {
			switch (c) {
				case '"': b.append("\\\""); break;
				case '\\': b.append("\\\\"); break;
				case '\n': b.append("\\n"); break;
				case '\r': b.append("\\r"); break;
				case '\t': b.append("\\t"); break;
				default:
					if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
					else b.append(c);
			}
		}
		return b.append("\"").toString();
	}

	private static String rank(String key) throws Exception {
		byte[] d = MessageDigest.getInstance("SHA-256").digest(key.getBytes(StandardCharsets.UTF_8));
		StringBuilder b = new StringBuilder();
		for (byte x : d) b.append(String.format("%02x", x));
		return b.toString();
	}

	@Override
	protected void run() throws Exception {
		String[] a = getScriptArgs();
		if (!a[0].equals("sample")) throw new IllegalArgumentException("mode");
		long delta = Long.parseUnsignedLong(a[1], 16);
		String seed = a[2];
		int count = Integer.parseInt(a[3]);
		String input = a[4];
		TreeMap<String, Function> ranked = new TreeMap<>();
		int eligible = 0;
		FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
		while (it.hasNext()) {
			Function f = it.next();
			if (f.isExternal() || f.isThunk()) continue;
			long body = f.getBody().getNumAddresses();
			if (body < 16 || body > 8192) continue;
			String entry = Long.toHexString(f.getEntryPoint().getOffset() - delta);
			ranked.put(rank("scorecard:" + seed + ":" + input + ":" + entry), f);
			eligible++;
		}
		List<Function> picked = new ArrayList<>();
		List<String> kinds = new ArrayList<>();
		for (int i = 6; i < a.length; i++) {
			Address addr = currentProgram.getAddressFactory().getDefaultAddressSpace()
				.getAddress(Long.parseUnsignedLong(a[i], 16) + delta);
			Function f = getFunctionContaining(addr);
			if (f != null) { picked.add(f); kinds.add("task"); }
		}
		for (Function f : ranked.values()) {
			if (picked.size() - kinds.stream().filter(k -> k.equals("task")).count() >= count) break;
			if (picked.contains(f)) continue;
			picked.add(f);
			kinds.add("sample");
		}
		DecompInterface ifc = new DecompInterface();
		DecompileOptions options = new DecompileOptions();
		options.grabFromProgram(currentProgram);
		ifc.setOptions(options);
		ifc.toggleCCode(true);
		ifc.toggleSyntaxTree(false);
		ifc.setSimplificationStyle("decompile");
		if (!ifc.openProgram(currentProgram)) throw new RuntimeException("decompiler: " + ifc.getLastMessage());
		StringBuilder s = new StringBuilder("{\"input\":").append(q(input)).append(",\"seed\":").append(q(seed));
		s.append(",\"delta\":").append(q(Long.toHexString(delta)));
		s.append(",\"image_base\":").append(q(currentProgram.getImageBase().toString()));
		s.append(",\"eligible\":").append(eligible).append(",\"functions\":[");
		for (int i = 0; i < picked.size(); i++) {
			Function f = picked.get(i);
			long t0 = System.nanoTime();
			DecompileResults r = ifc.decompileFunction(f, options.getDefaultTimeout(), monitor);
			long t1 = System.nanoTime();
			String status = r == null ? "failed" : r.isTimedOut() ? "timeout" :
				(!r.decompileCompleted() || r.getDecompiledFunction() == null) ? "failed" : "ok";
			if (i > 0) s.append(",");
			s.append("{\"kind\":").append(q(kinds.get(i)));
			s.append(",\"entry\":").append(q(Long.toHexString(f.getEntryPoint().getOffset() - delta)));
			s.append(",\"name\":").append(q(f.getName()));
			s.append(",\"body_addresses\":").append(f.getBody().getNumAddresses());
			s.append(",\"status\":").append(q(status));
			s.append(",\"decompile_ms\":").append((t1 - t0) / 1e6);
			s.append(",\"c\":").append(q(status.equals("ok") ? r.getDecompiledFunction().getC() : ""));
			s.append("}");
		}
		s.append("]}");
		ifc.dispose();
		try (Writer w = new OutputStreamWriter(new FileOutputStream(a[5]), StandardCharsets.UTF_8)) {
			w.write(s.toString());
		}
		println("ZWSCORE written " + a[5] + " functions=" + picked.size());
	}
}
