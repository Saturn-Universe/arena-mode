// Export Ghidra decompiler output (C) for all or selected functions.
// Script args: <out.c> [--list] [name|0xaddr ...]
//   --list           write "entry size name" for every function instead of C
//   name             global function name (e.g. main, FUN_00101189)
//   0xaddr           any address inside the function; also tried relative to image base (r2/objdump PIE offsets)
//@category Polaris
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;

import java.io.File;
import java.io.FileWriter;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

public class DecompileExport extends GhidraScript {

	private Function resolve(FunctionManager fm, String spec) {
		if (spec.toLowerCase().startsWith("0x")) {
			try {
				long v = Long.parseUnsignedLong(spec.substring(2), 16);
				Address a = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(v);
				Function f = fm.getFunctionContaining(a);
				if (f == null) {
					f = fm.getFunctionContaining(currentProgram.getImageBase().add(v));
				}
				return f;
			}
			catch (Exception e) {
				return null;
			}
		}
		List<Function> byName = getGlobalFunctions(spec);
		if (!byName.isEmpty()) {
			return byName.get(0);
		}
		for (Function f : fm.getFunctions(true)) {
			if (f.getName().equals(spec)) {
				return f;
			}
		}
		return null;
	}

	@Override
	public void run() throws Exception {
		String[] args = getScriptArgs();
		if (args.length < 1) {
			printerr("usage: DecompileExport <out.c> [--list] [name|0xaddr ...]");
			return;
		}
		File out = new File(args[0]);
		List<String> rest = new ArrayList<>(Arrays.asList(args).subList(1, args.length));
		boolean listOnly = rest.remove("--list");
		FunctionManager fm = currentProgram.getFunctionManager();

		List<Function> funcs = new ArrayList<>();
		List<String> missing = new ArrayList<>();
		if (rest.isEmpty()) {
			for (Function f : fm.getFunctions(true)) {
				if (!f.isExternal() && !f.isThunk()) {
					funcs.add(f);
				}
			}
		}
		else {
			for (String spec : rest) {
				Function f = resolve(fm, spec);
				if (f == null) {
					missing.add(spec);
				}
				else if (!funcs.contains(f)) {
					funcs.add(f);
				}
			}
		}

		try (PrintWriter pw = new PrintWriter(new FileWriter(out))) {
			pw.println("// program=" + currentProgram.getName() + " lang=" +
				currentProgram.getLanguageID() + " image_base=" + currentProgram.getImageBase());
			for (String m : missing) {
				pw.println("// NOT FOUND: " + m);
			}
			if (listOnly) {
				for (Function f : funcs) {
					pw.println(f.getEntryPoint() + "\t" + f.getBody().getNumAddresses() + "\t" + f.getName());
				}
			}
			else {
				DecompInterface ifc = new DecompInterface();
				ifc.setOptions(new DecompileOptions());
				ifc.toggleCCode(true);
				ifc.setSimplificationStyle("decompile");
				if (!ifc.openProgram(currentProgram)) {
					throw new Exception("decompiler failed to open program: " + ifc.getLastMessage());
				}
				try {
					for (Function f : funcs) {
						if (monitor.isCancelled()) {
							break;
						}
						pw.println();
						pw.println("// ===== " + f.getName() + " @ " + f.getEntryPoint() + " size=" +
							f.getBody().getNumAddresses());
						DecompileResults r = ifc.decompileFunction(f, 120, monitor);
						if (r != null && r.decompileCompleted() && r.getDecompiledFunction() != null) {
							pw.println(r.getDecompiledFunction().getC());
						}
						else {
							pw.println("// decompile failed: " + (r == null ? "null" : r.getErrorMessage()));
						}
					}
				}
				finally {
					ifc.dispose();
				}
			}
		}
		println("POLARIS_EXPORT functions=" + funcs.size() + " missing=" + missing.size() + " out=" +
			out.getAbsolutePath());
	}
}
