// Prepare an iRISC blob for analysis: linear-disassemble the whole image and
// create functions at address 0 and every call target. analyzeHeadless saves
// the program afterwards (no -readOnly), so the GhidraMCP headless server can
// then serve it with functions already defined.
//@category iRISC

import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.MemoryBlock;

import java.util.TreeSet;

public class IriscPrep extends GhidraScript {
    @Override
    public void run() throws Exception {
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
        TreeSet<Address> starts = new TreeSet<>();
        starts.add(currentProgram.getMinAddress());
        for (Instruction ins : currentProgram.getListing().getInstructions(true)) {
            if (ins.getFlowType().isCall()) {
                for (Address t : ins.getFlows()) starts.add(t);
            }
        }
        int made = 0;
        for (Address s : starts) {
            if (getFunctionContaining(s) == null) {
                try { if (createFunction(s, null) != null) made++; } catch (Exception e) { }
            }
        }
        println("IriscPrep: functions now = " + currentProgram.getFunctionManager().getFunctionCount()
                + " (created " + made + ")");
    }
}
