// Linear-disassemble an iRISC blob and write a full "addr  bytes  insn"
// listing to the path given as the first script arg (default /tmp/irisc.lst).
//@category iRISC

import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.MemoryBlock;

import java.io.BufferedWriter;
import java.io.FileWriter;

public class IriscDump extends GhidraScript {

    private String word(Instruction ins) {
        try {
            byte[] b = ins.getBytes();
            return String.format("%02x%02x%02x%02x", b[0]&0xff, b[1]&0xff, b[2]&0xff, b[3]&0xff);
        } catch (Exception e) { return "????????"; }
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String out = args.length > 0 ? args[0] : "/tmp/irisc.lst";

        // linear disassembly (fixed 4-byte insns, each confined to its own word)
        for (MemoryBlock blk : currentProgram.getMemory().getBlocks()) {
            if (!blk.isInitialized()) continue;
            Address a = blk.getStart(), end = blk.getEnd();
            while (a.compareTo(end) <= 0) {
                if (getInstructionAt(a) == null) {
                    AddressSet one = new AddressSet(a, a.add(3));
                    new DisassembleCommand(one, one, false).applyTo(currentProgram, monitor);
                }
                Instruction ins = getInstructionAt(a);
                a = (ins == null) ? a.add(4) : ins.getMaxAddress().add(1);
            }
        }

        try (BufferedWriter w = new BufferedWriter(new FileWriter(out))) {
            for (Instruction ins : currentProgram.getListing().getInstructions(true)) {
                w.write(String.format("%08x  %s  %s%n",
                        ins.getAddress().getOffset(), word(ins), ins.toString()));
            }
        }
        println("wrote listing to " + out);
    }
}
