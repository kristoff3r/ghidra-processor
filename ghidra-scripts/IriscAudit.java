// Headless audit of an iRISC code blob: linear-disassembles the whole
// initialized image (fixed 4-byte instructions) and reports which
// constructors are catch-all / unknown so we know what to improve.
//
//   ghidra-analyzeHeadless <proj> <name> -import IRON_PREP_CODE \
//     -processor iRISC:BE:32:default -loader BinaryLoader -noanalysis \
//     -scriptPath ghidra-scripts -postScript IriscAudit.java -deleteProject
//@category iRISC

import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.mem.MemoryBlock;

import java.util.*;

public class IriscAudit extends GhidraScript {

    static class Bucket {
        int count = 0;
        List<String> examples = new ArrayList<>();
    }

    private String word(Instruction ins) {
        try {
            byte[] b = ins.getBytes();
            return String.format("%02x%02x%02x%02x", b[0] & 0xff, b[1] & 0xff, b[2] & 0xff, b[3] & 0xff);
        } catch (Exception e) {
            return "????????";
        }
    }

    @Override
    public void run() throws Exception {
        Listing listing = currentProgram.getListing();

        // Linear disassembly: every instruction confined to its own 4 bytes
        // (iRISC is fixed-length, so this avoids flow-following misalignment).
        int decoded = 0, failed = 0;
        List<String> badAddrs = new ArrayList<>();

        for (MemoryBlock blk : currentProgram.getMemory().getBlocks()) {
            if (!blk.isInitialized()) continue;
            Address a = blk.getStart();
            Address end = blk.getEnd();
            while (a.compareTo(end) <= 0) {
                Instruction ins = getInstructionAt(a);
                if (ins == null) {
                    AddressSet one = new AddressSet(a, a.add(3));
                    new DisassembleCommand(one, one, false).applyTo(currentProgram, monitor);
                    ins = getInstructionAt(a);
                }
                if (ins == null) {
                    failed++;
                    if (badAddrs.size() < 40) badAddrs.add(a.toString());
                    a = a.add(4);
                } else {
                    decoded++;
                    a = ins.getMaxAddress().add(1);
                }
            }
        }

        // Tally mnemonics + isolate catch-all / unknown constructors.
        TreeMap<String, Integer> mnemonics = new TreeMap<>();
        TreeMap<String, Bucket> unknowns = new TreeMap<>();
        int total = 0;

        for (Instruction ins : listing.getInstructions(true)) {
            total++;
            String m = ins.getMnemonicString();
            mnemonics.merge(m, 1, Integer::sum);
            boolean isUnknown = m.startsWith("unk.") || m.startsWith("alu.") || m.contains("unk");
            if (isUnknown) {
                Bucket b = unknowns.computeIfAbsent(m, k -> new Bucket());
                b.count++;
                if (b.examples.size() < 4) {
                    b.examples.add(ins.getAddress() + ":" + word(ins) + "  " + ins.toString());
                }
            }
        }

        StringBuilder sb = new StringBuilder();
        sb.append("\n==================== iRISC AUDIT ====================\n");
        sb.append("program: ").append(currentProgram.getName()).append("\n");
        sb.append("decoded instructions: ").append(decoded)
          .append("   failed (bad) words: ").append(failed).append("\n");

        sb.append("\n---- UNKNOWN / CATCH-ALL constructors (by frequency) ----\n");
        unknowns.entrySet().stream()
            .sorted((x, y) -> y.getValue().count - x.getValue().count)
            .forEach(e -> {
                sb.append(String.format("%-14s  x%-6d\n", e.getKey(), e.getValue().count));
                for (String ex : e.getValue().examples) sb.append("        ").append(ex).append("\n");
            });

        sb.append("\n---- FULL MNEMONIC HISTOGRAM ----\n");
        mnemonics.entrySet().stream()
            .sorted((x, y) -> y.getValue() - x.getValue())
            .forEach(e -> sb.append(String.format("%-16s %d\n", e.getKey(), e.getValue())));

        if (!badAddrs.isEmpty()) {
            sb.append("\n---- first failed-to-decode addresses ----\n");
            sb.append(String.join(" ", badAddrs)).append("\n");
        }
        sb.append("=====================================================\n");

        print(sb.toString());
        println("iRISC audit complete: " + decoded + " decoded, " + failed + " failed, "
                + unknowns.size() + " distinct unknown constructors");
    }
}
