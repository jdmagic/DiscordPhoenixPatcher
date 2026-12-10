import { view } from "../shared/binary.ts";
import type { CodeRange, MappedSection } from "./image.ts";

function signExtend(value: number, bits: number) {
    const shift = 32 - bits;
    return (value << shift) >> shift;
}

// Successors of one instruction inside [start, end): undefined means fall through only.
function successors(instruction: number, pc: number): { targets: number[]; fallthrough: boolean } | undefined {
    if ((instruction & 0xfffffc1f) >>> 0 === 0xd65f0000 || (instruction & 0xfffffc1f) >>> 0 === 0xd61f0000) {
        return { targets: [], fallthrough: false }; // RET or BR
    }
    if ((instruction & 0xffe0001f) >>> 0 === 0xd4200000 || instruction >>> 16 === 0) {
        return { targets: [], fallthrough: false }; // BRK or UDF
    }
    if ((instruction & 0xfc000000) >>> 0 === 0x14000000) {
        return { targets: [pc + signExtend(instruction & 0x3ffffff, 26) * 4], fallthrough: false }; // B
    }
    if ((instruction & 0xff000010) >>> 0 === 0x54000000 || (instruction & 0x7e000000) === 0x34000000) {
        return { targets: [pc + signExtend((instruction >>> 5) & 0x7ffff, 19) * 4], fallthrough: true }; // B.cond, CBZ, CBNZ
    }
    if ((instruction & 0x7e000000) === 0x36000000) {
        return { targets: [pc + signExtend((instruction >>> 5) & 0x3fff, 14) * 4], fallthrough: true }; // TBZ, TBNZ
    }
}

/**
 * Finds arm64 function boundaries without unwind tables. Candidate entry points are BL targets and
 * code pointers from relocations; a candidate is accepted only if its local control flow reaches the reference.
 */
export function arm64FunctionLookup(
    { address, bytes }: MappedSection,
    codePointers: () => Iterable<number> = () => []
) {
    const code = view(bytes);
    const codeEnd = address + bytes.length;
    let starts: Uint32Array | undefined;

    function entryPoints() {
        const found = new Set<number>();
        for (let offset = 0; offset <= code.byteLength - 4; offset += 4) {
            const instruction = code.getUint32(offset, true);
            if ((instruction & 0xfc000000) >>> 0 === 0x94000000) {
                const target = address + offset + signExtend(instruction & 0x3ffffff, 26) * 4;
                if (target >= address && target < codeEnd) {
                    found.add(target - address);
                }
            }
        }
        for (const pointer of codePointers()) {
            if (pointer >= address && pointer < codeEnd && pointer % 4 === 0) {
                found.add(pointer - address);
            }
        }
        return Uint32Array.from(found).sort();
    }

    function reaches(start: number, end: number, reference: number) {
        const visited = new Set<number>();
        const pending = [start];
        while (pending.length) {
            let pc = pending.pop()!;
            while (pc >= start && pc < end && !visited.has(pc)) {
                if (pc === reference) {
                    return true;
                }
                visited.add(pc);
                const flow = successors(code.getUint32(pc - address, true), pc);
                if (!flow) {
                    pc += 4;
                    continue;
                }
                // Branches leaving the candidate are tail calls, so they are not followed.
                pending.push(...flow.targets.filter(target => target >= start && target < end));
                if (!flow.fallthrough) {
                    break;
                }
                pc += 4;
            }
        }
        return false;
    }

    return (reference: CodeRange, patchSize = 0): CodeRange => {
        starts ??= entryPoints();
        const offset = reference.start - address;
        let low = 0;
        let high = starts.length;
        while (low < high) {
            const middle = (low + high) >>> 1;
            if (starts[middle] <= offset) {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        if (low === 0) {
            throw new Error("Phoenix host experiment reference has no function boundary.");
        }
        const start = address + starts[low - 1];
        const end = low < starts.length ? address + starts[low] : codeEnd;
        if (reference.end > end || start + patchSize > end || !reaches(start, end, reference.start)) {
            throw new Error("Phoenix host experiment reference is outside a patchable function.");
        }
        return { start, end };
    };
}
