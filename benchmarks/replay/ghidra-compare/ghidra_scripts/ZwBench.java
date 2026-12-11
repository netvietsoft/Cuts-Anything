// Benchmark driver for the cuts versus Ghidra comparison (benchmarks/replay/ghidra-compare).
// Runs inside analyzeHeadless as a post script. Every mode writes plain JSON (or gzip JSON)
// so the Python side never parses Ghidra's log. Modes (first script argument):
//   all <summary.json> <texts.jsonl.gz|->   decompile every non-external function with the
//                                           default decompiler options and default timeout
//   inventory <out.json.gz>                 every function: entry, names, thunk target, size
//   list <addresses.txt> <out.json.gz>      decompile the listed entries (creating a function
//                                           where Ghidra has none) with a sidecar per function
//   one <address> <out.json> [window_bytes] decompile one function (cold first answer)
//   query <task> <argument> <out.json>      one agent task (see answer())
//   serve                                   read one request per line on stdin, answer each on
//                                           stdout between markers; "quit" ends
// @category cuts
import java.io.*;
import java.lang.management.ManagementFactory;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.zip.GZIPOutputStream;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.decompiler.*;
import ghidra.app.decompiler.component.DecompilerUtils;
import ghidra.app.script.GhidraScript;
import ghidra.program.database.mem.AddressSourceInfo;
import ghidra.program.database.mem.FileBytes;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.data.Enum;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.pcode.*;
import ghidra.program.model.symbol.*;

public class ZwBench extends GhidraScript {
	private static final char[] HEX_DIGITS = "0123456789abcdef".toCharArray();

	private DecompInterface ifc;
	private DecompileOptions options;
	private long startNanos;

	@Override
	protected void run() throws Exception {
		startNanos = System.nanoTime();
		program = currentProgram;
		String[] a = getScriptArgs();
		String mode = a[0];
		switch (mode) {
			case "all": decompileAll(a[1], a[2], Arrays.copyOfRange(a, 3, a.length)); break;
			case "inventory": writeGz(a[1], inventory()); break;
			case "list": list(a[1], a[2]); break;
			case "one": writeText(a[2], "{\"result\":" + one(a[1], a.length > 3 ? Integer.parseInt(a[3]) : 80) + ",\"done\":" + clock() + "}"); break;
			case "query": writeText(a[3], answer(a[1], a[2])); break;
			case "serve": serve(); break;
			default: throw new IllegalArgumentException("unknown mode " + mode);
		}
		if (ifc != null) {
			ifc.dispose();
		}
	}

	// ------------------------------------------------------------------ decompiler

	private void openDecompiler(boolean syntaxTree) {
		ifc = new DecompInterface();
		options = new DecompileOptions();
		options.grabFromProgram(currentProgram); // the program's (default) decompiler options
		ifc.setOptions(options);
		ifc.toggleCCode(true);
		ifc.toggleSyntaxTree(syntaxTree);
		ifc.setSimplificationStyle("decompile");
		if (!ifc.openProgram(currentProgram)) {
			throw new RuntimeException("decompiler did not start: " + ifc.getLastMessage());
		}
	}

	private DecompileResults decompile(Function f) {
		return ifc.decompileFunction(f, options.getDefaultTimeout(), monitor);
	}

	private static String status(DecompileResults r) {
		if (r == null) return "failed";
		if (r.isTimedOut()) return "timeout";
		if (r.isCancelled()) return "cancelled";
		if (r.failedToStart()) return "failed_to_start";
		if (!r.decompileCompleted() || r.getDecompiledFunction() == null) return "failed";
		return "ok";
	}

	// ------------------------------------------------------------------ all

	/** Wall clock (epoch ms), this JVM's CPU plus its children's, and resident memory now. */
	private String clock() {
		long cpuNs = ((com.sun.management.OperatingSystemMXBean) ManagementFactory.getOperatingSystemMXBean())
			.getProcessCpuTime();
		long childNs = 0, childRssKib = 0;
		for (ProcessHandle child : ProcessHandle.current().descendants().toList()) {
			childNs += child.info().totalCpuDuration().map(d -> d.toNanos()).orElse(0L);
			childRssKib += statusKib(child.pid(), "VmRSS:");
		}
		long pid = ProcessHandle.current().pid();
		return "{\"epoch_ms\":" + System.currentTimeMillis() + ",\"jvm_cpu_s\":" + cpuNs / 1e9 +
			",\"children_cpu_s\":" + childNs / 1e9 + ",\"jvm_hwm_kib\":" + statusKib(pid, "VmHWM:") +
			",\"jvm_rss_kib\":" + statusKib(pid, "VmRSS:") + ",\"children_rss_kib\":" + childRssKib + "}";
	}

	private static long statusKib(long pid, String key) {
		try (BufferedReader r = new BufferedReader(new FileReader("/proc/" + pid + "/status"))) {
			for (String line; (line = r.readLine()) != null;) {
				if (line.startsWith(key)) return Long.parseLong(line.substring(key.length()).trim().split("\\s+")[0]);
			}
		} catch (Exception e) {
			// not on Linux, or the process is gone
		}
		return -1;
	}

	/**
	 * The agent tasks answered right after auto-analysis, in the process that analysed the
	 * binary: the cold route of metrics 2 and 6. Arguments: target address, function name,
	 * string, interior address (any may be "-").
	 */
	private String coldAnswers(String[] a) throws Exception {
		StringBuilder s = new StringBuilder("{\"analysis_done\":").append(clock());
		String target = a[0], name = a[1], text = a[2], inside = a[3];
		String[][] plan = {{"decompile", target}, {"find_function_by_name", name}, {"find_by_string", text},
			{"find_by_address", inside}, {"xrefs_to", target}, {"callers", target}};
		for (String[] task : plan) {
			if (task[1].equals("-")) continue;
			String reply = answer(task[0], task[1].replace('\u0001', ' '));
			s.append(",").append(q(task[0])).append(":{\"reply\":").append(reply).append(",\"done\":").append(clock()).append("}");
		}
		return s.append("}").toString();
	}

	private void decompileAll(String summaryPath, String textsPath, String[] cold) throws Exception {
		String coldJson = cold.length >= 4 ? coldAnswers(cold) : "null";
		if (ifc != null) {
			ifc.dispose(); // the decompile-all pass starts its own decompiler
			ifc = null;
		}
		openDecompiler(false);
		long t0 = System.nanoTime();
		String startClock = clock();
		FunctionManager fm = currentProgram.getFunctionManager();
		int total = 0, thunks = 0, ok = 0, timeouts = 0, failed = 0, lines = 0;
		Map<String, Integer> statuses = new TreeMap<>();
		List<String> failures = new ArrayList<>();
		Writer texts = null;
		if (!textsPath.equals("-")) {
			texts = new OutputStreamWriter(new GZIPOutputStream(new FileOutputStream(textsPath), 1 << 16),
				StandardCharsets.UTF_8);
		}
		for (Function f : fm.getFunctions(true)) {
			total++;
			if (f.isThunk()) thunks++;
			DecompileResults r = decompile(f);
			String st = status(r);
			statuses.merge(st, 1, Integer::sum);
			String c = null;
			if (st.equals("ok")) {
				ok++;
				c = r.getDecompiledFunction().getC();
				lines += c.split("\n", -1).length;
			} else {
				if (st.equals("timeout")) timeouts++; else failed++;
				if (failures.size() < 50) {
					failures.add("{\"address\":" + q(hex(f.getEntryPoint())) + ",\"status\":" + q(st) +
						",\"message\":" + q(trim(r == null ? "" : r.getErrorMessage(), 200)) + "}");
				}
			}
			if (texts != null) {
				texts.write("{\"address\":" + q(hex(f.getEntryPoint())) + ",\"status\":" + q(st) +
					",\"c\":" + (c == null ? "null" : q(c)) + "}\n");
			}
		}
		if (texts != null) texts.close();
		long t1 = System.nanoTime();
		StringBuilder s = new StringBuilder("{");
		s.append("\"functions\":").append(total);
		s.append(",\"thunks\":").append(thunks);
		s.append(",\"external_functions\":").append(fm.getExternalFunctions().hasNext() ? count(fm.getExternalFunctions()) : 0);
		s.append(",\"decompiled\":").append(ok);
		s.append(",\"timeouts\":").append(timeouts);
		s.append(",\"failures\":").append(failed);
		s.append(",\"statuses\":").append(mapJson(statuses));
		s.append(",\"failure_examples\":[").append(String.join(",", failures)).append("]");
		s.append(",\"pseudocode_lines\":").append(lines);
		s.append(",\"decompile_timeout_s\":").append(options.getDefaultTimeout());
		s.append(",\"decompile_seconds\":").append((t1 - t0) / 1e9);
		s.append(",\"script_seconds\":").append((t1 - startNanos) / 1e9);
		s.append(",\"jvm_uptime_s\":").append(ManagementFactory.getRuntimeMXBean().getUptime() / 1e3);
		s.append(",\"instructions\":").append(currentProgram.getListing().getNumInstructions());
		s.append(",\"language\":").append(q(currentProgram.getLanguageID().toString()));
		s.append(",\"compiler\":").append(q(currentProgram.getCompilerSpec().getCompilerSpecID().toString()));
		s.append(",\"max_heap_bytes\":").append(Runtime.getRuntime().maxMemory());
		s.append(",\"decompile_all_start\":").append(startClock);
		s.append(",\"decompile_all_end\":").append(clock());
		s.append(",\"cold_answers\":").append(coldJson);
		s.append("}");
		writeText(summaryPath, s.toString());
	}

	private static int count(Iterator<?> it) {
		int n = 0;
		while (it.hasNext()) {
			it.next();
			n++;
		}
		return n;
	}

	// ------------------------------------------------------------------ inventory

	private String inventory() {
		FunctionManager fm = currentProgram.getFunctionManager();
		StringBuilder s = new StringBuilder("{\"functions\":[");
		boolean first = true;
		for (Function f : fm.getFunctions(true)) {
			if (!first) s.append(",");
			first = false;
			s.append(functionJson(f));
		}
		s.append("],\"externals\":[");
		first = true;
		for (FunctionIterator it = fm.getExternalFunctions(); it.hasNext();) {
			Function f = it.next();
			if (!first) s.append(",");
			first = false;
			s.append(externalJson(f));
		}
		s.append("],\"language\":").append(q(currentProgram.getLanguageID().toString()));
		s.append(",\"image_base\":").append(q(hex(currentProgram.getImageBase())));
		s.append("}");
		return s.toString();
	}

	private String functionJson(Function f) {
		StringBuilder s = new StringBuilder("{");
		s.append("\"address\":").append(q(hex(f.getEntryPoint())));
		s.append(",\"name\":").append(q(f.getName()));
		s.append(",\"qualified\":").append(q(f.getName(true)));
		s.append(",\"thunk\":").append(f.isThunk());
		if (f.isThunk()) {
			Function t = f.getThunkedFunction(true);
			if (t != null) s.append(",\"thunk_target\":").append(t.isExternal() ? externalJson(t) : q(hex(t.getEntryPoint())));
		}
		s.append(",\"body_bytes\":").append(f.getBody().getNumAddresses());
		s.append(",\"instructions\":").append(instructionCount(f));
		s.append(",\"source\":").append(q(f.getSymbol().getSource().toString()));
		s.append("}");
		return s.toString();
	}

	private String externalJson(Function f) {
		ExternalLocation loc = f.getExternalLocation();
		StringBuilder s = new StringBuilder("{\"external\":true");
		s.append(",\"name\":").append(q(f.getName()));
		s.append(",\"qualified\":").append(q(f.getName(true)));
		if (loc != null) {
			s.append(",\"library\":").append(q(loc.getLibraryName()));
			s.append(",\"label\":").append(q(loc.getLabel()));
			s.append(",\"original\":").append(q(loc.getOriginalImportedName()));
		}
		s.append("}");
		return s.toString();
	}

	private int instructionCount(Function f) {
		int n = 0;
		InstructionIterator it = currentProgram.getListing().getInstructions(f.getBody(), true);
		while (it.hasNext()) {
			it.next();
			n++;
		}
		return n;
	}

	// ------------------------------------------------------------------ list / one

	private Function functionAt(Address addr, boolean[] created) {
		FunctionManager fm = currentProgram.getFunctionManager();
		Function f = fm.getFunctionAt(addr);
		if (f != null) return f;
		// Ghidra has no function starting here: make one, as a user would
		// (disassemble, then create the function), and say so.
		if (currentProgram.getListing().getInstructionAt(addr) == null) {
			new DisassembleCommand(addr, null, true).applyTo(currentProgram, monitor);
		}
		CreateFunctionCmd cmd = new CreateFunctionCmd(addr);
		if (cmd.applyTo(currentProgram, monitor)) {
			created[0] = true;
			return fm.getFunctionAt(addr);
		}
		return null;
	}

	private void list(String addressesPath, String outPath) throws Exception {
		openDecompiler(true);
		List<String> addrs = new ArrayList<>();
		try (BufferedReader r = new BufferedReader(new FileReader(addressesPath))) {
			for (String line; (line = r.readLine()) != null;) {
				if (!line.isBlank()) addrs.add(line.trim());
			}
		}
		int tx = currentProgram.startTransaction("cuts bench: create missing functions");
		StringBuilder s = new StringBuilder("{");
		try {
			boolean first = true;
			for (String text : addrs) {
				if (!first) s.append(",");
				first = false;
				s.append(q(text)).append(":").append(functionRecord(toAddr(text), true));
			}
		} finally {
			currentProgram.endTransaction(tx, false); // never saved: the project stays as analysed
		}
		s.append("}");
		writeGz(outPath, s.toString());
	}

	private String one(String text, int windowBytes) {
		if (windowBytes < 1 || windowBytes > 1024) throw new IllegalArgumentException("one window bytes must be 1..1024");
		openDecompiler(false);
		int tx = currentProgram.startTransaction("cuts bench: one");
		try {
			return functionRecord(toAddr(text), false, windowBytes);
		} finally {
			currentProgram.endTransaction(tx, false);
		}
	}

	/** Text of one function, plus (with sidecar) what the replay translator needs. */
	private String functionRecord(Address addr, boolean sidecar) {
		return functionRecord(addr, sidecar, 0);
	}

	private String functionRecord(Address addr, boolean sidecar, int windowBytes) {
		boolean[] created = {false};
		Function f = functionAt(addr, created);
		StringBuilder s = new StringBuilder("{");
		if (f == null) {
			s.append("\"status\":\"no_function\"}");
			return s.toString();
		}
		long t0 = System.nanoTime();
		DecompileResults r = decompile(f);
		long t1 = System.nanoTime();
		String st = status(r);
		s.append("\"status\":").append(q(st));
		s.append(",\"created\":").append(created[0]);
		s.append(",\"name\":").append(q(f.getName()));
		s.append(",\"instructions\":").append(instructionCount(f));
		s.append(",\"body_bytes\":").append(f.getBody().getNumAddresses());
		s.append(",\"decompile_ms\":").append((t1 - t0) / 1e6);
		if (windowBytes > 0) s.append(",\"byte_evidence\":").append(byteEvidence(f, addr, windowBytes));
		if (!st.equals("ok")) {
			s.append(",\"message\":").append(q(trim(r == null ? "" : r.getErrorMessage(), 300)));
			s.append("}");
			return s.toString();
		}
		s.append(",\"c\":").append(q(r.getDecompiledFunction().getC()));
		if (sidecar) {
			try {
				s.append(",\"sidecar\":").append(sidecar(f, r));
			} catch (Exception e) {
				s.append(",\"sidecar_error\":").append(q(trim(e.toString(), 300)));
			}
		}
		s.append("}");
		return s.toString();
	}

	private static final class OriginalInstruction {
		String bytes;
		Long fileOffset;
		FileBytes file;
		String reason;
	}

	private OriginalInstruction originalInstruction(Instruction ins) {
		OriginalInstruction out = new OriginalInstruction();
		Memory memory = currentProgram.getMemory();
		StringBuilder bytes = new StringBuilder(ins.getLength() * 2);
		FileBytes file = null;
		long firstOffset = -1;
		for (int i = 0; i < ins.getLength(); i++) {
			Address at;
			try {
				at = ins.getMinAddress().add(i);
			} catch (Exception e) {
				out.reason = "address_overflow";
				return out;
			}
			MemoryBlock block = memory.getBlock(at);
			AddressSourceInfo source = memory.getAddressSourceInfo(at);
			if (block == null || !block.isInitialized() || block.isMapped() || source == null ||
				source.getMemoryBlockSourceInfo() == null ||
				source.getMemoryBlockSourceInfo().getFileBytes().isEmpty() || source.getFileOffset() < 0) {
				out.reason = "original_file_mapping_unavailable";
				return out;
			}
			FileBytes sourceFile = source.getMemoryBlockSourceInfo().getFileBytes().get();
			long offset = source.getFileOffset();
			if (i == 0) {
				file = sourceFile;
				firstOffset = offset;
			} else if (!file.equals(sourceFile) || offset != firstOffset + i) {
				out.reason = "noncontiguous_file_mapping";
				return out;
			}
			try {
				int value = source.getOriginalValue() & 0xff;
				bytes.append(HEX_DIGITS[value >>> 4]).append(HEX_DIGITS[value & 15]);
			} catch (IOException e) {
				out.reason = "original_file_read_failed";
				return out;
			}
		}
		out.bytes = bytes.toString();
		out.fileOffset = firstOffset;
		out.file = file;
		return out;
	}

	private String byteEvidence(Function f, Address start, int windowBytes) {
		StringBuilder s = new StringBuilder("{\"scope\":\"entry_window\",\"requested_bytes\":").append(windowBytes);
		s.append(",\"function_extent_status\":\"unknown\",\"graph_status\":\"not_evaluated\"");
		Address end;
		try {
			end = start.add(windowBytes - 1);
		} catch (Exception e) {
			return s.append(",\"window_status\":\"failed\",\"window_original_contiguity\":\"unknown\",\"reason\":\"address_overflow\",\"instructions\":[]}").toString();
		}
		int bodyCovered = 0;
		for (int i = 0; i < windowBytes; i++) {
			if (f.getBody().contains(start.add(i))) bodyCovered++;
		}
		int decoded = 0, original = 0, count = 0;
		FileBytes windowFile = null;
		long nextFileOffset = -1;
		boolean disjointFileMapping = false;
		String reason = null;
		StringBuilder rows = new StringBuilder("[");
		Address cursor = start;
		while (cursor != null && cursor.compareTo(end) <= 0 && count < 256) {
			Instruction ins = currentProgram.getListing().getInstructionAt(cursor);
			if (ins == null || !f.getBody().contains(cursor) ||
				!f.getBody().contains(ins.getMaxAddress()) || ins.getMaxAddress().compareTo(end) > 0) {
				reason = ins == null ? "instruction_missing" : "instruction_outside_window_or_body";
				break;
			}
			OriginalInstruction bytes = originalInstruction(ins);
			if (count > 0) rows.append(",");
			rows.append("{\"address\":").append(q(hex(cursor)));
			rows.append(",\"length\":").append(ins.getLength());
			rows.append(",\"mnemonic\":").append(q(ins.getMnemonicString()));
			rows.append(",\"bytes\":").append(q(bytes.bytes));
			rows.append(",\"file_offset\":").append(bytes.fileOffset == null ? "null" : q("0x" + Long.toHexString(bytes.fileOffset)));
			rows.append(",\"byte_source\":").append(q(bytes.bytes == null ? "unavailable" : "original_file"));
			if (bytes.reason != null) rows.append(",\"reason\":").append(q(bytes.reason));
			rows.append("}");
			decoded += ins.getLength();
			if (bytes.bytes != null) {
				if (windowFile == null) {
					windowFile = bytes.file;
				} else if (!windowFile.equals(bytes.file) || bytes.fileOffset != nextFileOffset) {
					disjointFileMapping = true;
				}
				nextFileOffset = bytes.fileOffset <= Long.MAX_VALUE - ins.getLength()
					? bytes.fileOffset + ins.getLength() : -1;
				original += ins.getLength();
			}
			count++;
			cursor = ins.getMaxAddress().next();
		}
		if (reason == null && decoded < windowBytes) reason = count >= 256 ? "instruction_limit" : "window_not_fully_decoded";
		if (reason == null && original < windowBytes) reason = "original_file_bytes_unavailable";
		if (reason == null && disjointFileMapping) reason = "disjoint_original_file_mapping";
		if (reason == null && bodyCovered < windowBytes) reason = "function_body_does_not_cover_window";
		s.append(",\"window_status\":").append(q(reason == null ? "complete" : "partial"));
		s.append(",\"window_original_contiguity\":").append(q(disjointFileMapping ? "disjoint" :
			original == windowBytes ? "contiguous" : "unknown"));
		s.append(",\"body_coverage_status\":").append(q(bodyCovered == windowBytes ? "covers_window" : "partial"));
		s.append(",\"body_covered_bytes\":").append(bodyCovered);
		s.append(",\"decoded_bytes\":").append(decoded);
		s.append(",\"original_file_bytes\":").append(original);
		if (reason != null) s.append(",\"reason\":").append(q(reason));
		s.append(",\"instructions\":").append(rows.append("]"));
		return s.append("}").toString();
	}

	// ------------------------------------------------------------------ sidecar

	/**
	 * What Ghidra itself knows about the names in one function's C: parameter and return
	 * storage, the memory each global name stands for, the target of each call name, the
	 * user-defined p-code operations it prints as calls, and C definitions of the data
	 * types it uses. All of it comes from the same decompilation (HighFunction, tokens).
	 */
	private String sidecar(Function f, DecompileResults r) {
		HighFunction hf = r.getHighFunction();
		Map<String, DataType> types = new LinkedHashMap<>();
		StringBuilder s = new StringBuilder("{");
		// parameters
		LocalSymbolMap lsm = hf.getLocalSymbolMap();
		s.append("\"params\":[");
		for (int i = 0; i < lsm.getNumParams(); i++) {
			HighSymbol p = lsm.getParamSymbol(i);
			if (i > 0) s.append(",");
			s.append("{\"name\":").append(q(p.getName()));
			s.append(",\"type\":").append(q(p.getDataType().getDisplayName()));
			s.append(",\"size\":").append(p.getSize());
			s.append(",\"storage\":").append(storageJson(p.getStorage())).append("}");
			note(types, p.getDataType());
		}
		s.append("]");
		FunctionPrototype proto = hf.getFunctionPrototype();
		s.append(",\"return\":{\"type\":").append(q(proto.getReturnType().getDisplayName()));
		s.append(",\"size\":").append(proto.getReturnType().getLength());
		s.append(",\"storage\":").append(storageJson(proto.getReturnStorage())).append("}");
		note(types, proto.getReturnType());
		s.append(",\"convention\":").append(q(String.valueOf(proto.getModelName())));
		// locals: their declared types
		for (Iterator<HighSymbol> it = lsm.getSymbols(); it.hasNext();) {
			HighSymbol sym = it.next();
			note(types, sym.getDataType());
		}
		// tokens: calls, globals, constants used as names, user ops, types in casts and fields
		Map<String, String> calls = new TreeMap<>();
		Map<String, String> globals = new TreeMap<>();
		Map<String, String> values = new TreeMap<>();
		Set<String> userops = new TreeSet<>();
		List<ClangToken> tokens = new ArrayList<>();
		collect(r.getCCodeMarkup(), tokens);
		for (ClangToken t : tokens) {
			String text = t.getText();
			if (t instanceof ClangFuncNameToken) {
				PcodeOp op = t.getPcodeOp();
				if (op == null) continue;
				if (op.getOpcode() == PcodeOp.CALLOTHER) {
					userops.add(text);
				} else if (op.getOpcode() == PcodeOp.CALL) {
					calls.put(text, targetJson(op.getInput(0).getAddress()));
				} else if (op.getOpcode() == PcodeOp.CALLIND) {
					calls.putIfAbsent(text, "{\"indirect\":true}");
				}
			} else if (t instanceof ClangTypeToken) {
				note(types, ((ClangTypeToken) t).getDataType());
			} else if (t instanceof ClangFieldToken) {
				note(types, ((ClangFieldToken) t).getDataType());
			} else if (t instanceof ClangVariableToken) {
				HighVariable hv = t.getHighVariable();
				Varnode vn = t.getVarnode();
				if (hv instanceof HighGlobal || (hv != null && hv.getSymbol() != null && hv.getSymbol().isGlobal())) {
					HighSymbol sym = hv.getSymbol();
					if (sym != null && !globals.containsKey(text)) {
						// The access's own type: `_DAT_x` is memory read or written at a
						// size other than the data defined there.
						DataType dt = sym.getDataType();
						if (hv.getDataType() != null && (dt == null || dt instanceof Undefined ||
							dt instanceof DefaultDataType || text.startsWith("_"))) {
							dt = hv.getDataType();
						}
						note(types, dt);
						Address ga = sym.getStorage().getMinAddress();
						globals.put(text, "{\"address\":" + q(ga == null ? null : hex(ga)) + ",\"type\":" +
							q(dt.getDisplayName()) + ",\"size\":" + dt.getLength() + ",\"decl\":" +
							q(declarator(dt, "ZG_NAME")) + blockJson(ga) + "}");
					}
				} else if ((hv == null || hv instanceof HighConstant) && !values.containsKey(text) &&
					text.matches("[A-Za-z_]\\w*") &&
					!text.matches("true|false")) {
					// A name printed for a constant pointer (&name or name): the symbol at
					// that address, with the type of the data defined there.
					Address at = null;
					if (vn != null && vn.isConstant()) {
						at = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(vn.getOffset());
					} else if (vn != null && vn.isAddress()) {
						at = vn.getAddress();
					} else if (vn == null && t.getPcodeOp() != null) {
						for (Varnode in : t.getPcodeOp().getInputs()) {
							if (!in.isConstant()) continue;
							Address cand = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(in.getOffset());
							Symbol sym = currentProgram.getSymbolTable().getPrimarySymbol(cand);
							if (sym != null && sym.getName().equals(text)) {
								at = cand;
								break;
							}
						}
					}
					if (at != null && currentProgram.getMemory().contains(at)) {
						Function fn = currentProgram.getFunctionManager().getFunctionAt(at);
						Data data = currentProgram.getListing().getDataAt(at);
						DataType dt = data != null ? data.getDataType() : null;
						if (dt != null) note(types, dt);
						String rec = "{\"address\":" + q(hex(at)) + ",\"function\":" + (fn != null) +
							",\"decl\":" + q(dt == null ? "undefined ZG_NAME" : declarator(dt, "ZG_NAME")) + "}";
						values.put(text, rec);
						Symbol sym = currentProgram.getSymbolTable().getPrimarySymbol(at);
						if (sym != null && sym.getName().equals(text) && !sym.getName(true).equals(text)) {
							values.put(sym.getName(true), rec); // as printed with its namespaces
						}
					}
				}
				if (hv != null) note(types, hv.getDataType());
			}
		}
		// User-defined p-code operations (CALLOTHER), by name, from the p-code itself.
		for (Iterator<PcodeOpAST> it = hf.getPcodeOps(); it.hasNext();) {
			PcodeOpAST op = it.next();
			if (op.getOpcode() == PcodeOp.CALLOTHER) {
				String n = currentProgram.getLanguage().getUserDefinedOpName((int) op.getInput(0).getOffset());
				if (n != null) userops.add(n);
			}
		}
		s.append(",\"calls\":").append(mapRaw(calls));
		s.append(",\"globals\":").append(mapRaw(globals));
		s.append(",\"values\":").append(mapRaw(values));
		s.append(",\"symbols\":").append(symbolsFor(tokens));
		s.append(",\"userops\":[");
		boolean first = true;
		for (String u : userops) {
			if (!first) s.append(",");
			first = false;
			s.append(q(u));
		}
		s.append("]");
		s.append(",\"types\":").append(q(typeDefinitions(types)));
		Map<String, String> names = new TreeMap<>();
		boolean renamed = false;
		for (DataType dt : types.values()) {
			if (collides(dt)) {
				renamed = true; // spelled in c_resolved, token by token
			} else if (!cname(dt).equals(dt.getDisplayName())) {
				names.put(dt.getDisplayName(), q(cname(dt)));
			}
		}
		s.append(",\"type_names\":").append(mapRaw(names));
		if (renamed) s.append(",\"c_resolved\":").append(q(resolvedText(r)));
		s.append(",\"data_organization\":{\"long\":").append(currentProgram.getDataTypeManager().getDataOrganization().getLongSize());
		s.append(",\"int\":").append(currentProgram.getDataTypeManager().getDataOrganization().getIntegerSize());
		s.append(",\"short\":").append(currentProgram.getDataTypeManager().getDataOrganization().getShortSize());
		s.append(",\"longlong\":").append(currentProgram.getDataTypeManager().getDataOrganization().getLongLongSize());
		s.append(",\"pointer\":").append(currentProgram.getDataTypeManager().getDataOrganization().getPointerSize());
		s.append(",\"char_signed\":").append(currentProgram.getDataTypeManager().getDataOrganization().isSignedChar());
		s.append(",\"wchar\":").append(currentProgram.getDataTypeManager().getDataOrganization().getWideCharSize());
		s.append("}}");
		return s.toString();
	}

	/** Identifiers in the text that name a symbol of the program, with its address. */
	private String symbolsFor(List<ClangToken> tokens) {
		SymbolTable st = currentProgram.getSymbolTable();
		Map<String, String> out = new TreeMap<>();
		for (ClangToken t : tokens) {
			if (!(t instanceof ClangVariableToken) && !(t instanceof ClangFuncNameToken)) continue;
			String text = t.getText();
			if (out.containsKey(text) || !text.matches("[A-Za-z_][\\w:.]*")) continue;
			// The label forms Ghidra prints for unnamed memory carry the address.
			java.util.regex.Matcher m = java.util.regex.Pattern
				.compile("^(?:_?DAT|PTR_\\w*?|LAB|FUN|s_\\w*?|u_\\w*?|switchD|caseD|BYTE|WORD|DWORD|QWORD)_([0-9a-fA-F]{6,16})$")
				.matcher(text);
			if (m.find()) {
				continue; // resolved from the name itself on the Python side
			}
			SymbolIterator it = st.getSymbols(text);
			List<String> addrs = new ArrayList<>();
			while (it.hasNext() && addrs.size() < 8) {
				Symbol sym = it.next();
				if (sym.isExternal()) {
					Function ef = currentProgram.getFunctionManager().getFunctionAt(sym.getAddress());
					addrs.add(ef != null ? externalJson(ef) : "{\"external\":true,\"name\":" + q(sym.getName()) + "}");
				} else {
					addrs.add("{\"address\":" + q(hex(sym.getAddress())) + ",\"type\":" + q(sym.getSymbolType().toString()) + "}");
				}
			}
			if (!addrs.isEmpty()) out.put(text, "[" + String.join(",", addrs) + "]");
		}
		return mapRaw(out);
	}

	/** The memory block holding addr (Ghidra's TEB analyzer puts the thread block in its own). */
	private String blockJson(Address addr) {
		if (addr == null) return "";
		MemoryBlock b = currentProgram.getMemory().getBlock(addr);
		if (b == null) return "";
		return ",\"block\":" + q(b.getName()) + ",\"block_offset\":" + addr.subtract(b.getStart());
	}

	private String targetJson(Address target) {
		Function f = currentProgram.getFunctionManager().getFunctionAt(target);
		if (f != null && f.isExternal()) return externalJson(f);
		if (target.isExternalAddress()) return "{\"external\":true}";
		StringBuilder s = new StringBuilder("{\"address\":").append(q(hex(target)));
		if (f != null) s.append(",\"name\":").append(q(f.getName()));
		return s.append("}").toString();
	}

	private static void collect(ClangNode node, List<ClangToken> out) {
		if (node instanceof ClangToken) {
			out.add((ClangToken) node);
			return;
		}
		for (int i = 0; i < node.numChildren(); i++) {
			collect(node.Child(i), out);
		}
	}

	private String storageJson(VariableStorage vs) {
		if (vs == null || vs.isVoidStorage() || vs.isUnassignedStorage()) return "null";
		Varnode[] parts = vs.getVarnodes();
		StringBuilder s = new StringBuilder("[");
		for (int i = 0; i < parts.length; i++) {
			Varnode v = parts[i];
			if (i > 0) s.append(",");
			if (v.isRegister()) {
				String reg = null;
				Register r = null;
				try {
					r = currentProgram.getRegister(v.getAddress(), v.getSize());
				} catch (Exception e) {
					// fall through
				}
				reg = r != null ? r.getName() : ("reg@" + v.getOffset());
				s.append("{\"register\":").append(q(reg)).append(",\"size\":").append(v.getSize()).append("}");
			} else if (v.getAddress().isStackAddress()) {
				s.append("{\"stack\":").append(v.getOffset()).append(",\"size\":").append(v.getSize()).append("}");
			} else {
				s.append("{\"other\":").append(q(v.toString())).append("}");
			}
		}
		return s.append("]").toString();
	}

	// ------------------------------------------------------------------ data types as C

	private void note(Map<String, DataType> types, DataType dt) {
		if (dt == null) return;
		while (true) {
			if (dt instanceof Pointer) {
				dt = ((Pointer) dt).getDataType();
			} else if (dt instanceof Array) {
				dt = ((Array) dt).getDataType();
			} else if (dt instanceof TypeDef && isBuiltinName(dt)) {
				return;
			} else {
				break;
			}
			if (dt == null) return;
		}
		if (dt instanceof BitFieldDataType) {
			note(types, ((BitFieldDataType) dt).getBaseDataType());
			return;
		}
		if (dt instanceof BuiltInDataType || dt instanceof DefaultDataType) return;
		String key = dt.getDisplayName();
		if (types.containsKey(key)) return;
		types.put(key, dt);
		if (dt instanceof TypeDef) {
			note(types, ((TypeDef) dt).getDataType());
		} else if (dt instanceof Composite) {
			for (DataTypeComponent c : ((Composite) dt).getDefinedComponents()) {
				note(types, c.getDataType());
			}
		} else if (dt instanceof FunctionDefinition) {
			// called through zr_icall: only the name matters
		}
	}

	private static boolean isBuiltinName(DataType dt) {
		return false;
	}

	/** C declarations of the noted types, in dependency order, with exact layouts. */
	private String typeDefinitions(Map<String, DataType> types) {
		StringBuilder forward = new StringBuilder();
		StringBuilder body = new StringBuilder();
		Set<String> done = new HashSet<>();
		for (DataType dt : types.values()) {
			if (dt instanceof Structure || dt instanceof Union) {
				String tag = (dt instanceof Union ? "union " : "struct ") + cname(dt);
				forward.append("typedef ").append(tag).append(" ").append(cname(dt)).append(";\n");
			}
		}
		// Typedef chains that end at a struct or union (`typedef ASN1_ITEM_st ASN1_ITEM;
		// typedef ASN1_ITEM ASN1_ITEM_EXP;`) need only the tags above: they come right after
		// them, base first. (Review fix: emitted on demand, a cycle through a pointer to such
		// a typedef printed the alias before its base.)
		for (DataType dt : types.values()) {
			forwardAlias(dt, forward, done);
		}
		for (DataType dt : types.values()) {
			emit(dt, types, done, body, new HashSet<>());
		}
		return forward.toString() + body.toString();
	}

	private boolean forwardAlias(DataType dt, StringBuilder out, Set<String> done) {
		if (dt instanceof Structure || dt instanceof Union) return true;
		if (!(dt instanceof TypeDef)) return false;
		String name = cname(dt);
		if (done.contains(name)) return true;
		DataType base = ((TypeDef) dt).getDataType();
		if (base == null || !forwardAlias(base, out, done)) return false;
		if (name.equals(cname(base))) return true; // the tag's own typedef, emitted above
		out.append("typedef ").append(declarator(base, name)).append(";\n");
		done.add(name);
		return true;
	}

	private void emit(DataType dt, Map<String, DataType> types, Set<String> done, StringBuilder out, Set<String> active) {
		String name = cname(dt);
		if (active.contains(name)) return;
		if (done.contains(name)) {
			// an alias written up front: what it names, if held by value, still comes first
			if (dt instanceof TypeDef) emitValueDeps(((TypeDef) dt).getDataType(), types, done, out, active);
			return;
		}
		active.add(name);
		// dependencies held by value come first
		if (dt instanceof TypeDef) {
			DataType base = ((TypeDef) dt).getDataType();
			emitValueDeps(base, types, done, out, active);
			out.append("typedef ").append(declarator(base, name)).append(";\n");
		} else if (dt instanceof Structure && (dt.isZeroLength() || dt.isNotYetDefined())) {
			out.append("struct ").append(name).append(" {};\n"); // a zero-size struct (Go's noCopy)
		} else if (dt instanceof Structure) {
			Structure st = (Structure) dt;
			for (DataTypeComponent c : st.getDefinedComponents()) {
				DataType cd = c.getDataType();
				emitValueDeps(cd instanceof BitFieldDataType ? ((BitFieldDataType) cd).getBaseDataType() : cd,
					types, done, out, active);
			}
			out.append("struct ").append(name).append(" {\n");
			int at = 0, pad = 0;
			Set<String> fieldNames = new HashSet<>();
			long atBits = 0; // bit position while bitfields are open (packed: contiguous, LSB first)
			for (DataTypeComponent c : st.getDefinedComponents()) {
				if (c.isBitFieldComponent()) {
					BitFieldDataType bf = (BitFieldDataType) c.getDataType();
					long want = (long) c.getOffset() * 8 + bf.getBitOffset();
					// (Review fix: atBits is not rounded up to the next byte here, which put
					// every bitfield after the first of a byte past its place and wrote
					// "#error overlapping bitfield" for tar's re_pattern_buffer.)
					if (want < atBits) {
						out.append("#error overlapping bitfield in ").append(name).append("\n");
						continue;
					}
					while (want > atBits) {
						long k = Math.min(64, want - atBits);
						out.append("  zg_u64 : ").append(k).append(";\n");
						atBits += k;
					}
					String field = fieldName(c);
					out.append("  ").append(cname(bf.getBaseDataType())).append(" ").append(field).append(" : ")
						.append(bf.getBitSize()).append(";\n");
					atBits += bf.getBitSize();
					at = (int) ((atBits + 7) / 8);
					continue;
				}
				if (atBits > (long) at * 8 - 8 && atBits % 8 != 0) {
					out.append("  zg_u8 : ").append(8 - atBits % 8).append(";\n"); // close the byte
					atBits += 8 - atBits % 8;
				}
				// Undefined bytes between components: Ghidra's text names them field_0x<offset>.
				for (; at < c.getOffset(); at++) {
					out.append("  undefined field_0x").append(Integer.toHexString(at)).append(";\n");
				}
				if (c.getOffset() < at) continue; // overlapping component: Ghidra does not make these
				String field = fieldName(c);
				if (!fieldNames.add(field)) field = field + "_zg" + c.getOffset(); // Go's repeated blank `_`
				out.append("  ").append(declarator(c.getDataType(), field)).append(";\n");
				at = c.getOffset() + Math.max(c.getLength(), 0);
				atBits = (long) at * 8;
			}
			if (atBits % 8 != 0) {
				out.append("  zg_u8 : ").append(8 - atBits % 8).append(";\n");
			}
			for (; at < st.getLength() && st.getLength() - at <= 256; at++) {
				out.append("  undefined field_0x").append(Integer.toHexString(at)).append(";\n");
			}
			if (st.getLength() > at) {
				out.append("  unsigned char zg_pad").append(pad++).append("[").append(st.getLength() - at).append("];\n");
			}
			out.append("} __attribute__((packed, aligned(").append(Math.max(1, st.getAlignment())).append(")));\n");
			out.append("_Static_assert(sizeof(struct ").append(name).append(") == ").append(Math.max(st.getLength(), 0))
				.append(" || ").append(st.getLength()).append(" <= 1, \"size of ").append(name).append("\");\n");
		} else if (dt instanceof Union) {
			Union un = (Union) dt;
			for (DataTypeComponent c : un.getDefinedComponents()) emitValueDeps(c.getDataType(), types, done, out, active);
			out.append("union ").append(name).append(" {\n");
			for (DataTypeComponent c : un.getDefinedComponents()) {
				if (c.isBitFieldComponent()) {
					out.append("#error bitfield component in ").append(name).append("\n");
					continue;
				}
				String field = fieldName(c);
				out.append("  ").append(declarator(c.getDataType(), field)).append(";\n");
			}
			out.append("  unsigned char zg_size[").append(Math.max(un.getLength(), 1)).append("];\n");
			out.append("} __attribute__((packed, aligned(").append(Math.max(1, un.getAlignment())).append(")));\n");
		} else if (dt instanceof Enum) {
			Enum en = (Enum) dt;
			int len = en.getLength();
			String base = len == 1 ? "zg_u8" : len == 2 ? "zg_u16" : len == 4 ? "zg_u32" : "zg_u64";
			out.append("typedef ").append(base).append(" ").append(name).append(";\n");
			out.append("enum {");
			boolean first = true;
			for (String n : en.getNames()) {
				out.append(first ? " " : ", ").append(n).append(" = ").append(en.getValue(n)).append("LL");
				first = false;
			}
			out.append(" };\n");
		} else if (dt instanceof FunctionDefinition) {
			out.append("typedef zr_u64 ").append(name).append("();\n");
		} else {
			out.append("typedef ").append(declarator(dt, name)).append(";\n");
		}
		active.remove(name);
		done.add(name);
	}

	/** A component's field name as a C identifier: Ghidra's PE header structures name
	 * array fields with their dimension (`e_res[4]`), which the declarator adds again. */
	private static String fieldName(DataTypeComponent c) {
		String f = c.getFieldName() != null ? c.getFieldName() : c.getDefaultFieldName();
		return f.replaceAll("(\\[\\d+\\])+$", "");
	}

	private void emitValueDeps(DataType dt, Map<String, DataType> types, Set<String> done, StringBuilder out, Set<String> active) {
		while (dt instanceof Array || dt instanceof Pointer) {
			if (dt instanceof Array) {
				dt = ((Array) dt).getDataType();
			} else {
				// Behind a pointer a struct or union only needs its tag (declared up
				// front); a typedef, enum or function type must already be declared.
				dt = ((Pointer) dt).getDataType();
				if (dt == null || dt instanceof Structure || dt instanceof Union) return;
			}
		}
		if (dt == null || dt instanceof BuiltInDataType || dt instanceof DefaultDataType) return;
		emit(dt, types, done, out, active);
	}

	/** A C declarator for name with Ghidra type dt. */
	private String declarator(DataType dt, String name) {
		if (dt == null) return "zg_undefined " + name;
		if (dt instanceof Pointer) {
			DataType to = ((Pointer) dt).getDataType();
			if (to instanceof Array) return declarator(to, "(*" + name + ")");
			if (to == null) return "void *" + name;
			if (to instanceof FunctionDefinition) {
				// Ghidra's archives give a function type and the pointer typedef to it
				// the same name (FARPROC); calls through it go through zr_icall anyway.
				return "code *" + name;
			}
			if (dt.getLength() != currentProgram.getDefaultPointerSize() && dt.getLength() > 0) {
				return "zg_u" + (dt.getLength() * 8) + " " + name; // a pointer of another width
			}
			return declarator(to, "*" + name);
		}
		if (dt instanceof Array) {
			Array a = (Array) dt;
			return declarator(a.getDataType(), name + "[" + a.getNumElements() + "]");
		}
		if (dt instanceof FunctionDefinition) {
			return "zr_u64 " + name + "()";
		}
		return cname(dt) + " " + name;
	}

	/**
	 * Names of Ghidra's built-in types and C's own. A program type with one of these names
	 * (Go's 8-byte `int` and `uint`, a `byte` or `string` typedef) prints exactly like the
	 * built-in in Ghidra's C; the replay translation spells it zgt_<name>, using the
	 * type each token carries (see resolvedText).
	 */
	private static final Set<String> BUILTIN_NAMES = new HashSet<>(Arrays.asList("int", "uint", "char", "uchar",
		"schar", "short", "ushort", "long", "ulong", "longlong", "ulonglong", "byte", "sbyte", "word", "sword",
		"dword", "sdword", "qword", "sqword", "bool", "float", "double", "void", "wchar_t", "wchar16", "wchar32",
		"code", "pointer", "string", "undefined", "undefined1", "undefined2", "undefined4", "undefined8",
		"int8_t", "int16_t", "int32_t", "int64_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t", "size_t",
		"ssize_t", "uintptr_t", "intptr_t", "float4", "float8", "float10", "uint3", "int3", "uint16", "int16"));

	private static Program program;
	private static final Map<String, Boolean> FUNCTION_NAMES = new HashMap<>();

	/** True when a function (or import) is named n: a type of that name (`stat`) prints
	 * exactly like the function in Ghidra's C. */
	private static boolean isFunctionName(String n) {
		return FUNCTION_NAMES.computeIfAbsent(n, k -> {
			for (Symbol s : program.getSymbolTable().getSymbols(k)) {
				if (s.getSymbolType() == SymbolType.FUNCTION) return true;
			}
			return false;
		});
	}

	private static boolean collides(DataType dt) {
		return !(dt instanceof BuiltInDataType) && !(dt instanceof DefaultDataType) &&
			(BUILTIN_NAMES.contains(dt.getDisplayName()) || isFunctionName(dt.getDisplayName()));
	}

	/** The name Ghidra prints for a type, as a C identifier where it needs to be one. */
	private static String cname(DataType dt) {
		String n = dt.getDisplayName();
		if (dt instanceof BuiltInDataType || dt instanceof DefaultDataType) {
			if (dt instanceof DefaultDataType) return "undefined";
			return n.replace(' ', '_');
		}
		if (collides(dt)) return "zgt_" + n;
		return n.replaceAll("[^A-Za-z0-9_]", "_");
	}

	/** Ghidra's C text with every type token that collides with a built-in name spelled
	 * as its cname; otherwise exactly the printed text (PrettyPrinter's layout). */
	private static String resolvedText(DecompileResults r) {
		StringBuilder s = new StringBuilder();
		for (ClangLine line : DecompilerUtils.toLines(r.getCCodeMarkup())) {
			s.append(line.getIndentString());
			for (ClangToken t : line.getAllTokens()) {
				if (t instanceof ClangTypeToken && ((ClangTypeToken) t).getDataType() != null &&
					collides(((ClangTypeToken) t).getDataType())) {
					s.append(cname(((ClangTypeToken) t).getDataType()));
				} else {
					s.append(t.getText());
				}
			}
			s.append("\n");
		}
		return s.toString();
	}

	// ------------------------------------------------------------------ agent tasks

	/** One agent task; the reply is JSON. */
	private String answer(String task, String arg) {
		FunctionManager fm = currentProgram.getFunctionManager();
		long t0 = System.nanoTime();
		StringBuilder s = new StringBuilder("{\"task\":").append(q(task)).append(",\"argument\":").append(q(arg));
		switch (task) {
			case "find_function_by_name": {
				s.append(",\"functions\":[");
				boolean first = true;
				// The name as given and, for Mach-O C symbols, with its leading underscore.
				for (String n : new String[] {arg, "_" + arg}) {
					for (Symbol sym : currentProgram.getSymbolTable().getSymbols(n)) {
						Function f = fm.getFunctionAt(sym.getAddress());
						if (f == null || f.isExternal()) continue;
						if (!first) s.append(",");
						first = false;
						s.append(functionJson(f));
					}
					if (!first) break;
				}
				// also functions whose qualified name ends with the query (Go and C++ names)
				if (first) {
					for (Function f : fm.getFunctions(true)) {
						if (f.getName(true).equals(arg) || f.getName(true).endsWith("::" + arg)) {
							if (!first) s.append(",");
							first = false;
							s.append(functionJson(f));
						}
					}
				}
				s.append("]");
				break;
			}
			case "find_by_address": {
				Function f = fm.getFunctionContaining(toAddr(arg));
				s.append(",\"function\":").append(f == null ? "null" : functionJson(f));
				break;
			}
			case "decompile": {
				if (ifc == null) openDecompiler(false);
				int tx = currentProgram.startTransaction("cuts bench: decompile");
				try {
					s.append(",\"result\":").append(functionRecord(toAddr(arg), false));
				} finally {
					currentProgram.endTransaction(tx, false);
				}
				break;
			}
			case "xrefs_to": {
				s.append(",\"references\":[");
				boolean first = true;
				for (Reference ref : getReferencesTo(toAddr(arg))) {
					if (!first) s.append(",");
					first = false;
					Function from = fm.getFunctionContaining(ref.getFromAddress());
					s.append("{\"source\":").append(q(hex(ref.getFromAddress())));
					s.append(",\"type\":").append(q(ref.getReferenceType().toString()));
					s.append(",\"function\":").append(from == null ? "null" : q(hex(from.getEntryPoint()))).append("}");
				}
				s.append("]");
				break;
			}
			case "callers": {
				Function f = fm.getFunctionAt(toAddr(arg));
				s.append(",\"callers\":[");
				if (f != null) {
					boolean first = true;
					for (Function c : f.getCallingFunctions(monitor)) {
						if (!first) s.append(",");
						first = false;
						s.append("{\"address\":").append(q(hex(c.getEntryPoint()))).append(",\"name\":").append(q(c.getName())).append("}");
					}
				}
				s.append("]");
				s.append(",\"function_found\":").append(f != null);
				break;
			}
			case "find_by_string": {
				s.append(",\"strings\":[");
				boolean first = true;
				int shown = 0;
				for (Data d : currentProgram.getListing().getDefinedData(true)) {
					if (!d.hasStringValue()) continue;
					Object v = d.getValue();
					if (v == null || !v.toString().contains(arg)) continue;
					if (!first) s.append(",");
					first = false;
					s.append("{\"address\":").append(q(hex(d.getAddress()))).append(",\"text\":").append(q(trim(v.toString(), 200)));
					s.append(",\"functions\":[");
					Set<String> fns = new TreeSet<>();
					collectUsers(d.getAddress(), fns, 0);
					s.append(String.join(",", fns.stream().map(ZwBench::q).toList()));
					s.append("]}");
					if (++shown >= 64) break;
				}
				if (first) {
					// No defined string holds the text (Go keeps string bytes undefined and
					// unterminated): search memory for its bytes, as a user would with
					// Search > Memory, and take the references to the start of the
					// string blob holding each hit.
					shown = memorySearch(arg, s, shown);
				}
				s.append("]");
				break;
			}
			default:
				s.append(",\"error\":\"unknown task\"");
		}
		s.append(",\"seconds\":").append((System.nanoTime() - t0) / 1e9).append("}");
		return s.toString();
	}

	private int memorySearch(String text, StringBuilder s, int shown) {
		Memory mem = currentProgram.getMemory();
		List<byte[]> needles = new ArrayList<>();
		needles.add(text.getBytes(StandardCharsets.UTF_8));
		needles.add(text.getBytes(StandardCharsets.UTF_16LE));
		boolean first = true;
		for (byte[] needle : needles) {
			for (MemoryBlock b : mem.getBlocks()) {
				if (!b.isInitialized() || b.isExecute()) continue;
				Address at = b.getStart();
				while (at != null && shown < 64) {
					Address hit = mem.findBytes(at, b.getEnd(), needle, null, true, monitor);
					if (hit == null) break;
					// back to the nearest referenced address of the same string (no NUL between)
					Address start = hit;
					Set<String> fns = new TreeSet<>();
					for (int back = 0; back <= 256; back++) {
						Address cand;
						try {
							cand = hit.subtract(back);
							if (back > 0 && mem.getByte(cand) == 0) break;
						} catch (Exception e) {
							break;
						}
						collectUsers(cand, fns, 0);
						if (!fns.isEmpty()) {
							start = cand;
							break;
						}
						if (cand.equals(b.getStart())) break;
					}
					if (!first) s.append(",");
					first = false;
					s.append("{\"address\":").append(q(hex(start))).append(",\"match\":").append(q(hex(hit)))
						.append(",\"text\":").append(q(text)).append(",\"via\":\"memory search\",\"functions\":[");
					s.append(String.join(",", fns.stream().map(ZwBench::q).toList())).append("]}");
					shown++;
					at = hit.add(1);
				}
			}
		}
		return shown;
	}

	/** Functions that reference addr from code, directly or through one pointer in data. */
	private void collectUsers(Address addr, Set<String> out, int depth) {
		FunctionManager fm = currentProgram.getFunctionManager();
		for (Reference ref : getReferencesTo(addr)) {
			Address from = ref.getFromAddress();
			Function f = fm.getFunctionContaining(from);
			if (f != null) {
				out.add(hex(f.getEntryPoint()));
			} else if (depth == 0) {
				Data d = currentProgram.getListing().getDataContaining(from);
				if (d != null) collectUsers(d.getMinAddress(), out, 1);
			}
		}
	}

	// ------------------------------------------------------------------ serve

	private void serve() throws Exception {
		BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
		PrintStream out = new PrintStream(new FileOutputStream(FileDescriptor.out), true, "UTF-8");
		out.println("@@ready");
		for (String line; (line = in.readLine()) != null;) {
			line = line.trim();
			if (line.isEmpty()) continue;
			if (line.equals("quit")) break;
			String[] parts = line.split(" ", 2);
			String reply;
			try {
				reply = answer(parts[0], parts.length > 1 ? parts[1] : "");
			} catch (Exception e) {
				reply = "{\"error\":" + q(trim(e.toString(), 300)) + "}";
			}
			out.println("@@begin");
			out.println(reply);
			out.println("@@end");
		}
	}

	// ------------------------------------------------------------------ helpers

	private static String hex(Address a) {
		return a == null ? null : "0x" + Long.toHexString(a.getOffset());
	}

	private static String trim(String s, int n) {
		if (s == null) return "";
		return s.length() > n ? s.substring(0, n) : s;
	}

	static String q(String s) {
		if (s == null) return "null";
		StringBuilder b = new StringBuilder("\"");
		for (int i = 0; i < s.length(); i++) {
			char c = s.charAt(i);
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

	private static String mapJson(Map<String, Integer> m) {
		StringBuilder s = new StringBuilder("{");
		boolean first = true;
		for (Map.Entry<String, Integer> e : m.entrySet()) {
			if (!first) s.append(",");
			first = false;
			s.append(q(e.getKey())).append(":").append(e.getValue());
		}
		return s.append("}").toString();
	}

	private static String mapRaw(Map<String, String> m) {
		StringBuilder s = new StringBuilder("{");
		boolean first = true;
		for (Map.Entry<String, String> e : m.entrySet()) {
			if (!first) s.append(",");
			first = false;
			s.append(q(e.getKey())).append(":").append(e.getValue());
		}
		return s.append("}").toString();
	}

	private static void writeText(String path, String text) throws IOException {
		try (Writer w = new OutputStreamWriter(new FileOutputStream(path), StandardCharsets.UTF_8)) {
			w.write(text);
			w.write("\n");
		}
	}

	private static void writeGz(String path, String text) throws IOException {
		try (Writer w = new OutputStreamWriter(new GZIPOutputStream(new FileOutputStream(path)), StandardCharsets.UTF_8)) {
			w.write(text);
		}
	}
}
