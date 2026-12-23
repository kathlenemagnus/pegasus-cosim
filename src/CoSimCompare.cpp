#include "CoSimCompare.hpp"

#include "include/PegasusTypes.hpp"
#include "include/PegasusUtils.hpp"

#include <limits>
#include <map>
#include <set>
#include <sstream>
#include <stdexcept>

namespace cosim
{
    namespace
    {
        using Category = Mismatch::Category;
        using pegasus::Addr;
        using pegasus::Opcode;
        using pegasus::cosim::Event;

        std::string toHex(uint64_t value)
        {
            std::ostringstream os;
            os << "0x" << std::hex << value;
            return os.str();
        }

        std::string toHex(const std::optional<uint64_t> & value, const char* none)
        {
            return value ? toHex(*value) : std::string(none);
        }

        // An event's opcode is left at its maximum value when the event has no instruction
        // (e.g. the fetch faulted)
        constexpr Opcode NO_OPCODE = std::numeric_limits<Opcode>::max();

        bool hasOpcode(const Event & event) { return event.getOpcode() != NO_OPCODE; }

        std::string formatOpcode(bool valid, Opcode opcode)
        {
            return valid ? toHex(opcode) : std::string("none");
        }

        std::string formatTrap(bool trapped, uint64_t code)
        {
            return trapped ? "cause " + toHex(code) : std::string("none");
        }

        constexpr pegasus::ExcpCode NO_EXCEPTION = std::numeric_limits<pegasus::ExcpCode>::max();

        // Whether a step took a trap. An event with an exception type (e.g. one built by
        // SpikeCoSim) trapped. Pegasus does not set the exception type, and its "current
        // exception" is set on trap entry and only cleared by xRET, so it stays set throughout
        // a trap handler: a Pegasus step entered a trap when the exception after the step is
        // valid and differs from the one before it. (A trap inside a handler with the same
        // cause as the one being handled is missed.)
        bool trapped(const Event & event)
        {
            if (event.getExceptionType() != pegasus::ExcpType::INVALID)
            {
                return true;
            }
            return event.getExceptionCode() != NO_EXCEPTION &&
                   event.getExceptionCode() != event.getPrevExceptionCode();
        }

        std::string formatPriv(pegasus::PrivMode priv)
        {
            std::ostringstream os;
            os << priv; // Pegasus's PrivMode operator<<: U, S, H, M or INVALID
            return os.str();
        }

        uint64_t maskToBits(uint64_t value, uint32_t bits)
        {
            return (bits >= 64) ? value : (value & ((uint64_t(1) << bits) - 1));
        }

        // Integer and FP registers are kept in one map, ordered x0..x31 then f0..f31
        enum RegFile
        {
            INT = 0,
            FP = 1
        };
        using RegKey = std::pair<int, uint32_t>;

        std::string regName(const RegKey & key)
        {
            return (key.first == INT ? "x" : "f") + std::to_string(key.second);
        }

        // Integer and FP register writes of an event, and the CSRs it wrote. Integer values
        // are masked to XLEN. x0 is skipped: Spike logs writes to it. Vector registers are
        // skipped.
        void collectRegisterWrites(const Event & event, uint32_t xlen,
                                   std::map<RegKey, uint64_t> & regs,
                                   std::set<uint32_t> & csrs_written,
                                   std::map<uint32_t, std::string> & csr_names)
        {
            for (const auto & write : event.getRegisterWrites())
            {
                const auto & id = write.reg_id;
                if (id.reg_type == pegasus::RegType::INTEGER && id.reg_num != 0)
                {
                    regs[{INT, id.reg_num}] =
                        maskToBits(pegasus::getValueFromByteVector<uint64_t>(write.value), xlen);
                }
                else if (id.reg_type == pegasus::RegType::FLOATING_POINT)
                {
                    regs[{FP, id.reg_num}] =
                        pegasus::getValueFromByteVector<uint64_t>(write.value);
                }
                else if (id.reg_type == pegasus::RegType::CSR)
                {
                    csrs_written.insert(id.reg_num);
                    if (!id.reg_name.empty())
                    {
                        csr_names[id.reg_num] = id.reg_name;
                    }
                }
            }
        }

        // Memory writes made by the instruction itself, in program order. Pegasus also
        // records hardware writes (e.g. page table A/D updates), which Spike does not log.
        std::vector<const Event::MemWriteAccess*> instructionWrites(const Event & event)
        {
            std::vector<const Event::MemWriteAccess*> writes;
            for (const auto & write : event.getMemoryWrites())
            {
                if (write.source == pegasus::MemAccessSource::INSTRUCTION)
                {
                    writes.push_back(&write);
                }
            }
            return writes;
        }

        bool ignored(const CompareContext & context, Category category, const std::string & field)
        {
            return context.ignore && context.ignore->ignores(category, field);
        }
    } // namespace

    const char* toString(Mismatch::Category category)
    {
        switch (category)
        {
            case Category::PC:
                return "pc";
            case Category::OPCODE:
                return "opcode";
            case Category::TRAP:
                return "trap";
            case Category::PRIV:
                return "priv";
            case Category::REG:
                return "reg";
            case Category::MEM:
                return "mem";
            case Category::CSR:
                return "csr";
        }
        return "unknown";
    }

    std::optional<Mismatch::Category> categoryFromString(const std::string & name)
    {
        for (auto category : {Category::PC, Category::OPCODE, Category::TRAP, Category::PRIV,
                              Category::REG, Category::MEM, Category::CSR})
        {
            if (name == toString(category))
            {
                return category;
            }
        }
        return std::nullopt;
    }

    std::ostream & operator<<(std::ostream & os, const Mismatch & mismatch)
    {
        os << toString(mismatch.category) << " mismatch on " << mismatch.field
           << ": Pegasus " << mismatch.pegasus_value << ", Spike " << mismatch.spike_value;
        return os;
    }

    void IgnoreList::add(const std::string & spec)
    {
        const auto colon = spec.find(':');
        const std::string category_name = spec.substr(0, colon);
        const auto category = categoryFromString(category_name);
        if (!category)
        {
            throw std::invalid_argument("Unknown comparison category '" + category_name +
                                        "' in '" + spec +
                                        "' (expected pc, opcode, trap, priv, reg, mem or csr)");
        }
        entries_.push_back(
            {*category, colon == std::string::npos ? std::string() : spec.substr(colon + 1)});
        specs_.push_back(spec);
    }

    bool IgnoreList::ignores(Mismatch::Category category, const std::string & field) const
    {
        for (const auto & entry : entries_)
        {
            if (entry.category == category && (entry.field.empty() || entry.field == field))
            {
                return true;
            }
        }
        return false;
    }

    std::optional<Mismatch> compareEvents(const Event & pegasus_event, const Event & spike_event,
                                          const CompareContext & context)
    {
        const uint32_t xlen = context.xlen;

        // 1. PC
        if (!ignored(context, Category::PC, "pc") && pegasus_event.getPc() != spike_event.getPc())
        {
            return Mismatch{Category::PC, "pc", toHex(pegasus_event.getPc()),
                            toHex(spike_event.getPc())};
        }

        // 2. Opcode (16-bit for compressed instructions in both models)
        const bool pegasus_has_opcode = hasOpcode(pegasus_event);
        const bool spike_has_opcode = hasOpcode(spike_event);
        if (!ignored(context, Category::OPCODE, "opcode") &&
            (pegasus_has_opcode != spike_has_opcode ||
             (pegasus_has_opcode && pegasus_event.getOpcode() != spike_event.getOpcode())))
        {
            return Mismatch{Category::OPCODE, "opcode",
                            formatOpcode(pegasus_has_opcode, pegasus_event.getOpcode()),
                            formatOpcode(spike_has_opcode, spike_event.getOpcode())};
        }

        // 3. Next PC. Catches a wrong branch, jump or trap on the instruction that caused
        // it, rather than on the next step's PC.
        if (!ignored(context, Category::PC, "next_pc") &&
            pegasus_event.getNextPc() != spike_event.getNextPc())
        {
            return Mismatch{Category::PC, "next_pc", toHex(pegasus_event.getNextPc()),
                            toHex(spike_event.getNextPc())};
        }

        // 4. Trap. Pegasus does not record whether a trap was an interrupt, so only the
        // cause numbers are compared.
        const bool pegasus_trapped = trapped(pegasus_event);
        const bool spike_trapped = trapped(spike_event);
        const uint64_t pegasus_code = pegasus_trapped ? pegasus_event.getExceptionCode() : 0;
        const uint64_t spike_code = spike_trapped ? spike_event.getExceptionCode() : 0;
        const std::string pegasus_trap = formatTrap(pegasus_trapped, pegasus_code);
        const std::string spike_trap = formatTrap(spike_trapped, spike_code);
        if (pegasus_trapped != spike_trapped)
        {
            if (!ignored(context, Category::TRAP, "trap"))
            {
                return Mismatch{Category::TRAP, "trap", pegasus_trap, spike_trap};
            }
        }
        else if (pegasus_trapped && pegasus_code != spike_code)
        {
            if (!ignored(context, Category::TRAP, "cause"))
            {
                return Mismatch{Category::TRAP, "cause", pegasus_trap, spike_trap};
            }
        }

        // 5. Privilege mode after the step
        const pegasus::PrivMode pegasus_next_priv = pegasus_event.getNextPrivilegeMode();
        const pegasus::PrivMode spike_next_priv = spike_event.getNextPrivilegeMode();
        if (!ignored(context, Category::PRIV, "priv") && pegasus_next_priv != spike_next_priv)
        {
            return Mismatch{Category::PRIV, "priv", formatPriv(pegasus_next_priv),
                            formatPriv(spike_next_priv)};
        }

        // 6. Integer and FP register writes. Integer values are compared at XLEN and FP values
        // at 64 bits, including NaN boxing.
        std::map<RegKey, uint64_t> pegasus_regs;
        std::map<RegKey, uint64_t> spike_regs;
        std::map<uint32_t, std::string> csr_names;
        std::set<uint32_t> csrs_written;
        collectRegisterWrites(pegasus_event, xlen, pegasus_regs, csrs_written, csr_names);
        // Second, so Spike's CSR names win: Pegasus's may be empty
        collectRegisterWrites(spike_event, xlen, spike_regs, csrs_written, csr_names);

        std::set<RegKey> regs_written;
        for (const auto & [key, value] : pegasus_regs)
        {
            regs_written.insert(key);
        }
        for (const auto & [key, value] : spike_regs)
        {
            regs_written.insert(key);
        }
        for (const auto & key : regs_written)
        {
            const std::string name = regName(key);
            if (ignored(context, Category::REG, name))
            {
                continue;
            }
            const auto pegasus_it = pegasus_regs.find(key);
            const auto spike_it = spike_regs.find(key);
            const std::optional<uint64_t> pegasus_value =
                (pegasus_it != pegasus_regs.end()) ? std::optional(pegasus_it->second)
                                                   : std::nullopt;
            const std::optional<uint64_t> spike_value =
                (spike_it != spike_regs.end()) ? std::optional(spike_it->second) : std::nullopt;
            if (pegasus_value != spike_value)
            {
                return Mismatch{Category::REG, name, toHex(pegasus_value, "not written"),
                                toHex(spike_value, "not written")};
            }
        }

        // 7. Memory writes made by the instruction, in program order. Addresses are virtual:
        // Spike's commit log has no physical addresses.
        // (Ignoring the whole "mem" category makes every field below ignored.)
        {
            const auto pegasus_writes = instructionWrites(pegasus_event);
            const auto spike_writes = instructionWrites(spike_event);

            if (pegasus_writes.size() != spike_writes.size())
            {
                if (!ignored(context, Category::MEM, "count"))
                {
                    return Mismatch{Category::MEM, "count", std::to_string(pegasus_writes.size()),
                                    std::to_string(spike_writes.size())};
                }
            }
            else
            {
                for (size_t i = 0; i < pegasus_writes.size(); ++i)
                {
                    const auto & pw = *pegasus_writes[i];
                    const auto & sw = *spike_writes[i];
                    // Pegasus records a virtual address of 0 for AMO and SC writes, which use
                    // the physical address only. Use the physical address for those.
                    const Addr pegasus_addr = maskToBits(pw.vaddr != 0 ? pw.vaddr : pw.paddr, xlen);
                    if (!ignored(context, Category::MEM, "addr") && pegasus_addr != sw.vaddr)
                    {
                        return Mismatch{Category::MEM, "addr", toHex(pegasus_addr),
                                        toHex(sw.vaddr)};
                    }
                    if (!ignored(context, Category::MEM, "size") && pw.size != sw.size)
                    {
                        return Mismatch{Category::MEM, "size @ " + toHex(sw.vaddr),
                                        std::to_string(pw.size), std::to_string(sw.size)};
                    }
                    // Both models write at most 8 bytes per access. A wider write only gets
                    // here when "mem:size" is ignored; its value is not compared.
                    if (pw.value.size() > sizeof(uint64_t) || sw.value.size() > sizeof(uint64_t))
                    {
                        continue;
                    }
                    const uint32_t bits = static_cast<uint32_t>(std::min<size_t>(sw.size, 8) * 8);
                    const uint64_t pegasus_data =
                        maskToBits(pegasus::getValueFromByteVector<uint64_t>(pw.value), bits);
                    const uint64_t spike_data =
                        maskToBits(pegasus::getValueFromByteVector<uint64_t>(sw.value), bits);
                    const bool is_tohost = context.tohost_addr && sw.vaddr >= *context.tohost_addr &&
                                           sw.vaddr < *context.tohost_addr + 8;
                    if (!is_tohost && !ignored(context, Category::MEM, "value") &&
                        pegasus_data != spike_data)
                    {
                        return Mismatch{Category::MEM, "value @ " + toHex(sw.vaddr),
                                        toHex(pegasus_data), toHex(spike_data)};
                    }
                }
            }
        }

        // 8. CSRs. The models log different CSR side effects (e.g. fflags, mstatus.FS), so
        // compare the current values of every CSR either model wrote rather than the lists
        // of writes.
        for (const uint32_t csr : csrs_written)
        {
            const auto name_it = csr_names.find(csr);
            const std::string name =
                (name_it != csr_names.end()) ? name_it->second : "csr_" + toHex(csr);
            if (ignored(context, Category::CSR, name))
            {
                continue;
            }
            std::optional<uint64_t> pegasus_value = context.pegasus_csr(csr);
            std::optional<uint64_t> spike_value = context.spike_csr(csr);
            if (pegasus_value)
            {
                pegasus_value = maskToBits(*pegasus_value, xlen);
            }
            if (spike_value)
            {
                spike_value = maskToBits(*spike_value, xlen);
            }
            if (pegasus_value != spike_value)
            {
                return Mismatch{Category::CSR, name, toHex(pegasus_value, "missing"),
                                toHex(spike_value, "missing")};
            }
        }

        return std::nullopt;
    }
} // namespace cosim
