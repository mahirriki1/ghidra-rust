// Optional post-analysis export for the small original Linux worker fixtures.
// This script receives no ground truth and makes no program edits.
// @category ghidra-rust

import com.google.gson.Gson;
import ghidra.app.util.headless.HeadlessScript;
import ghidra.app.util.opinion.ElfLoader;
import ghidra.framework.Application;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.Reference;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

public class CollectFacts extends HeadlessScript {
    private long delta;

    private long original(Address address) {
        return Math.subtractExact(address.getOffset(), delta);
    }

    @Override
    protected void run() throws Exception {
        String name = currentProgram.getName();
        Long base = ElfLoader.getElfOriginalImageBase(currentProgram);
        if (analysisTimeoutOccurred() || base == null || !name.matches("[a-zA-Z0-9_-]{1,96}")) {
            throw new IllegalStateException("Unsupported or incomplete corpus input " + name);
        }
        delta = Math.subtractExact(currentProgram.getImageBase().getOffset(), base);
        AddressSpace space = currentProgram.getAddressFactory().getDefaultAddressSpace();
        List<Long> entries = new ArrayList<>();
        List<List<Long>> calls = new ArrayList<>();
        List<List<Long>> sites = new ArrayList<>();
        List<List<Object>> accesses = new ArrayList<>();
        int remaining = 16384;
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            if (--remaining < 0) {
                throw new IllegalStateException("Fixture exceeds function limit");
            }
            if (space.equals(f.getEntryPoint().getAddressSpace())) {
                entries.add(original(f.getEntryPoint()));
            }
        }
        for (Instruction i : currentProgram.getListing().getInstructions(true)) {
            if (--remaining < 0) {
                throw new IllegalStateException("Fixture exceeds instruction limit");
            }
            Function owner = getFunctionContaining(i.getAddress());
            // A handler can be disassembled without belonging to the
            // original function's body. Preserve such call sites separately.
            var flow = i.getPrototype().getFlowType(i.getInstructionContext());
            if (flow.isCall() && !flow.isComputed()) {
                for (Address target : i.getFlows()) {
                    if (--remaining < 0) {
                        throw new IllegalStateException("Fixture exceeds flow limit");
                    }
                    if (space.equals(target.getAddressSpace())) {
                        sites.add(List.of(original(i.getAddress()), original(target)));
                        if (owner != null && space.equals(owner.getEntryPoint().getAddressSpace())) {
                            calls.add(List.of(original(owner.getEntryPoint()), original(target)));
                        }
                    }
                }
            }
            if (owner == null || !space.equals(owner.getEntryPoint().getAddressSpace())) {
                continue;
            }
            long start = original(owner.getEntryPoint());
            for (Reference ref : i.getReferencesFrom()) {
                if (--remaining < 0) {
                    throw new IllegalStateException("Fixture exceeds reference limit");
                }
                if (!space.equals(ref.getToAddress().getAddressSpace())) {
                    continue;
                }
                long target = original(ref.getToAddress());
                var type = ref.getReferenceType();
                if (type.isRead()) {
                    accesses.add(List.of(start, target, false));
                }
                if (type.isWrite()) {
                    accesses.add(List.of(start, target, true));
                }
            }
        }
        var facts = Map.of("entries", entries, "calls", calls, "accesses", accesses);
        var result = Map.of("version", Application.getApplicationVersion(),
            "language", currentProgram.getLanguageID().getIdAsString(),
            "sha256", currentProgram.getExecutableSHA256().toLowerCase(), "facts", facts,
            "sites", sites);
        Path output = Path.of(getScriptArgs()[0]).resolve(name);
        Files.writeString(output, new Gson().toJson(result), StandardOpenOption.CREATE_NEW);
    }
}
