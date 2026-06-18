// Fast prep for large iRISC blobs (e.g. MAIN_CODE, ~1M instructions):
// disassemble the whole initialized range in ONE DisassembleCommand (no
// flow-following — iRISC is fixed 4-byte), then create functions at call
// targets. analyzeHeadless saves afterward.
//@category iRISC

import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.MemoryBlock;

import java.util.TreeSet;

public class IriscPrepFast extends GhidraScript {
    @Override
    public void run() throws Exception {
        AddressSet all = new AddressSet();
        for (MemoryBlock blk : currentProgram.getMemory().getBlocks()) {
            if (blk.isInitialized()) all.addRange(blk.getStart(), blk.getEnd());
        }
        long t0 = System.currentTimeMillis();
        // single command: seed = whole range, restricted = whole range, no flow
        DisassembleCommand cmd = new DisassembleCommand(all, all, false);
        cmd.applyTo(currentProgram, monitor);
        long t1 = System.currentTimeMillis();

        // Function starts: the canonical prologue `csr.r r3l, retaddr`
        // (encoded 0x480300bc) begins almost every function — far more reliable
        // than call targets (which land in data and split functions mid-body).
        int insns = 0;
        TreeSet<Address> starts = new TreeSet<>();
        starts.add(currentProgram.getMinAddress());
        for (Instruction ins : currentProgram.getListing().getInstructions(true)) {
            insns++;
            byte[] b = ins.getBytes();
            if (b.length == 4 && b[0] == (byte)0x48 && b[1] == (byte)0x03
                    && b[2] == (byte)0x00 && b[3] == (byte)0xbc) {
                starts.add(ins.getAddress());
            }
        }
        long t2 = System.currentTimeMillis();
        int made = 0;
        for (Address s : starts) {
            if (getFunctionContaining(s) == null) {
                try { if (createFunction(s, null) != null) made++; } catch (Exception e) {}
            }
        }
        long t3 = System.currentTimeMillis();
        println(String.format("IriscPrepFast: %d insns, %d funcs (disasm %dms, scan %dms, funcs %dms)",
                insns, currentProgram.getFunctionManager().getFunctionCount(),
                t1 - t0, t2 - t1, t3 - t2));
    }
}
