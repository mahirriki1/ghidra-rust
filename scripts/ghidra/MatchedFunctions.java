// Optional Ghidra 12.2 post-script for benchmark-functions.py.
// Use -noanalysis. Follow flow and decompile only the supplied entries.
// @category ghidra-rust

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.util.headless.HeadlessScript;
import ghidra.app.util.opinion.ElfLoader;
import ghidra.framework.Application;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.HexFormat;

public class MatchedFunctions extends HeadlessScript {
	@Override
	protected void run() throws Exception {
		String[] args = getScriptArgs();
		if (args.length < 3 || args.length > 10 ||
			!args[1].equalsIgnoreCase(currentProgram.getExecutableSHA256())) {
			throw new IllegalArgumentException("Expected output, input SHA-256 and 1–8 entries");
		}
		JsonObject output = new JsonObject();
		output.addProperty("sha256", currentProgram.getExecutableSHA256());
		output.addProperty("version", Application.getApplicationVersion());
		output.addProperty("java", System.getProperty("java.version"));
		output.addProperty("language", currentProgram.getLanguageID().getIdAsString());
		output.addProperty("compiler", currentProgram.getCompilerSpec().getCompilerSpecID().getIdAsString());
		output.addProperty("heap_bytes", Runtime.getRuntime().maxMemory());
		JsonArray results = new JsonArray();
		output.add("functions", results);

		// PE keeps its preferred base. Undo Ghidra's ELF rebasing for comparisons.
		Long original = ElfLoader.getElfOriginalImageBase(currentProgram);
		long delta = original == null ? 0 :
			Math.subtractExact(currentProgram.getImageBase().getOffset(), original);
		output.addProperty("rebase", delta);
		var space = currentProgram.getAddressFactory().getDefaultAddressSpace();
		var listing = currentProgram.getListing();
		DecompInterface decompiler = new DecompInterface();
		try {
			DecompileOptions options = new DecompileOptions();
			options.grabFromProgram(currentProgram);
			decompiler.setOptions(options);
			decompiler.toggleCCode(true);
			decompiler.toggleSyntaxTree(true);
			if (!decompiler.openProgram(currentProgram)) {
				throw new IllegalStateException(decompiler.getLastMessage());
			}
			for (int i = 2; i < args.length; i++) {
				long entry = Long.parseUnsignedLong(args[i], 16);
				Address address = space.getAddress(Math.addExact(entry, delta));
				var block = currentProgram.getMemory().getBlock(address);
				if (block == null || !block.isExecute() || !block.isInitialized()) {
					throw new IllegalArgumentException("Expected an executable entry");
				}
				if (listing.getInstructionAt(address) == null) {
					DisassembleCommand cmd = new DisassembleCommand(address, null, true);
					cmd.enableCodeAnalysis(false);
					if (!cmd.applyTo(currentProgram, monitor)) {
						throw new IllegalStateException("Cannot disassemble " + address);
					}
				}
				Function function = listing.getFunctionAt(address);
				if (function == null) {
					function = createFunction(address, null);
				}
				else {
					// PE exports can already have a one-byte placeholder. With
					// -noanalysis, no analyzer extends it after disassembly.
					// Follow the same flow rules used for newly created bodies.
					var body = CreateFunctionCmd.getFunctionBody(currentProgram, address, false, monitor);
					monitor.checkCancelled();
					if (!body.equals(function.getBody())) {
						function.setBody(body);
					}
				}
				if (function == null || function.isExternal()) {
					throw new IllegalStateException("Cannot define " + address);
				}
				JsonObject result = new JsonObject();
				result.addProperty("address", Long.toUnsignedString(entry, 16));
				JsonArray instructions = new JsonArray();
				result.add("instructions", instructions);
				var iterator = listing.getInstructions(function.getBody(), true);
				while (iterator.hasNext()) {
					if (instructions.size() == 2048) {
						throw new IllegalStateException("Instruction cap exceeded");
					}
					Instruction instruction = iterator.next();
					JsonArray pair = new JsonArray();
					pair.add(Long.toUnsignedString(Math.subtractExact(
						instruction.getAddress().getOffset(), delta), 16));
					pair.add(HexFormat.of().formatHex(instruction.getBytes()));
					instructions.add(pair);
				}
				var code = decompiler.decompileFunction(function, 30, monitor);
				if (!code.decompileCompleted() || code.getDecompiledFunction() == null) {
					throw new IllegalStateException("Cannot decompile " + address);
				}
				String text = code.getDecompiledFunction().getC();
				if (text.isBlank() || text.getBytes(StandardCharsets.UTF_8).length > 2 * 1024 * 1024) {
					throw new IllegalStateException("Missing or oversized C output");
				}
				result.addProperty("text", text);
				results.add(result);
			}
		}
		finally {
			decompiler.dispose();
		}
		Files.writeString(Path.of(args[0]), new Gson().toJson(output), StandardOpenOption.CREATE_NEW);
	}
}
