#include "SpikeCoSim.hpp"

// Pegasus headers before Spike's: Spike's encoding.h defines macros (e.g. CSR names) that
// could clash with names in Pegasus's headers
#include "cosim/EventBuilder.hpp"

#include "riscv/cfg.h"
#include "riscv/disasm.h"
#include "riscv/encoding.h"
#include "riscv/mmu.h"
#include "riscv/processor.h"
#include "riscv/sim.h"

#include <array>
#include <csignal>
#include <iostream>
#include <sstream>
#include <optional>
#include <ostream>
#include <stdexcept>

namespace cosim
{
    namespace
    {
        using pegasus::cosim::EventAccessor;
        using pegasus::cosim::EventBuilder;

        // Spike's commit-log register types (the low 4 bits of a log_reg_write key)
        enum SpikeRegType : uint64_t
        {
            SPIKE_REG_INT = 0,
            SPIKE_REG_FP = 1,
            SPIKE_REG_VEC = 2,
            SPIKE_REG_VSTATUS = 3, // vstatus changed (key 3 only)
            SPIKE_REG_CSR = 4,
        };

        // Spike's privilege encoding (prv) is the same as Pegasus's PrivMode
        PrivMode toPrivMode(reg_t prv)
        {
            return (prv < pegasus::N_PRIV_MODES) ? static_cast<PrivMode>(prv) : PrivMode::INVALID;
        }

        pegasus::ExcpType exceptionType(bool interrupt, uint64_t code)
        {
            if (interrupt)
            {
                return pegasus::ExcpType::INTERRUPT;
            }
            switch (code)
            {
                case CAUSE_USER_ECALL:
                case CAUSE_SUPERVISOR_ECALL:
                case CAUSE_VIRTUAL_SUPERVISOR_ECALL:
                case CAUSE_MACHINE_ECALL:
                    return pegasus::ExcpType::SYSTEM_CALL;
            }
            return pegasus::ExcpType::FAULT;
        }

        // Register name for a Spike commit-log register key
        std::string regName(uint64_t key)
        {
            const uint64_t index = key >> 4;
            switch (key & 0xf)
            {
                case SPIKE_REG_INT:
                    return "x" + std::to_string(index);
                case SPIKE_REG_FP:
                    return "f" + std::to_string(index);
                case SPIKE_REG_VEC:
                    return "v" + std::to_string(index);
                case SPIKE_REG_CSR:
                {
                    const std::string name = csr_name(static_cast<int>(index));
                    if (name != "unknown-csr")
                    {
                        return name;
                    }
                    std::ostringstream os;
                    os << "csr_0x" << std::hex << index;
                    return os.str();
                }
            }
            std::ostringstream os;
            os << "reg_0x" << std::hex << key;
            return os.str();
        }

        [[noreturn]] void notImplemented(const char* method)
        {
            throw std::logic_error(std::string("SpikeCoSim::") + method + " is not implemented");
        }

        // Same as make_mems() in spike_main/spike.cc
        std::vector<std::pair<reg_t, abstract_mem_t*>>
        makeMems(const std::vector<mem_cfg_t> & layout)
        {
            std::vector<std::pair<reg_t, abstract_mem_t*>> mems;
            mems.reserve(layout.size());
            for (const auto & cfg : layout)
            {
                mems.emplace_back(cfg.get_base(), new mem_t(cfg.get_size()));
            }
            return mems;
        }
    } // namespace

    SpikeCoSim::SpikeCoSim(const std::vector<std::vector<std::string>> & workload,
                           const std::string & isa, const std::string & priv, size_t num_harts,
                           const std::string & log_file) :
        isa_(isa),
        priv_(priv),
        num_harts_(num_harts),
        next_euid_(num_harts, 1),
        events_(num_harts)
    {
        if (workload.size() != 1 || workload.front().empty())
        {
            throw std::invalid_argument("SpikeCoSim requires exactly one workload");
        }
        if (num_harts == 0)
        {
            throw std::invalid_argument("SpikeCoSim requires at least one hart");
        }

        // Spike's defaults (2 GiB of memory at DRAM_BASE), with our ISA, privilege modes
        // and harts. cfg_t keeps pointers to isa_ and priv_.
        cfg_ = std::make_unique<cfg_t>();
        cfg_->isa = isa_.c_str();
        cfg_->priv = priv_.c_str();
        cfg_->hartids.clear();
        for (size_t i = 0; i < num_harts; ++i)
        {
            cfg_->hartids.push_back(i);
        }

        const std::vector<device_factory_sargs_t> plugin_device_factories;
        const bool halted = false;
        const bool dtb_discovery = false;
        // Without a device tree Spike has no boot ROM or CLINT and starts at the ELF entry
        // point, like Pegasus. This also avoids needing the dtc program.
        const bool dtb_enabled = false;
        const char* dtb_file = nullptr;
        const bool socket_enabled = false;
        FILE* cmd_file = nullptr;
        const std::optional<debug_module_config_t> dm_config = std::nullopt;
        const std::optional<unsigned long long> instruction_limit = std::nullopt;

        const auto mems = makeMems(cfg_->mem_layout);
        for (const auto & [base, mem] : mems)
        {
            mems_.emplace_back(mem);
        }

        // htif_t's constructor installs its own SIGINT, SIGTERM and SIGABRT handlers.
        // Restore the previous ones (e.g. Sparta's backtrace handler) afterwards.
        constexpr std::array<int, 3> htif_signals = {SIGINT, SIGTERM, SIGABRT};
        std::array<struct sigaction, htif_signals.size()> saved_handlers;
        for (size_t i = 0; i < htif_signals.size(); ++i)
        {
            sigaction(htif_signals[i], nullptr, &saved_handlers[i]);
        }

        sim_ = std::make_unique<sim_t>(cfg_.get(), halted, mems,
                                       plugin_device_factories, dtb_discovery, workload.front(),
                                       dm_config, log_file.c_str(), dtb_enabled, dtb_file,
                                       socket_enabled, cmd_file, instruction_limit);

        for (size_t i = 0; i < htif_signals.size(); ++i)
        {
            sigaction(htif_signals[i], &saved_handlers[i], nullptr);
        }

        // Without a device tree Spike never reads an mmu-type, so it would support only
        // bare mode and ignore satp writes. Use the MMU of Spike's default device tree:
        // Sv32 for RV32, up to Sv57 for RV64.
        for (size_t i = 0; i < num_harts; ++i)
        {
            processor_t* hart = sim_->get_core(i);
            hart->set_max_vaddr_bits(hart->get_isa().get_max_xlen() == 32 ? 32 : 57);
        }

        // Record every instruction's register writes and memory accesses in the commit log
        const bool enable_log = false;
        const bool enable_commitlog = true;
        sim_->configure_log(enable_log, enable_commitlog);

        // Load the workload and reset the harts
        sim_->start();
    }

    SpikeCoSim::~SpikeCoSim() noexcept = default;

    void SpikeCoSim::finish() { notImplemented("finish"); }

    size_t SpikeCoSim::getHartIndex_(CoreId core_id, HartId hart_id) const
    {
        if (core_id != 0)
        {
            throw std::out_of_range("SpikeCoSim only supports core 0, got core " +
                                    std::to_string(core_id));
        }
        if (hart_id >= num_harts_)
        {
            throw std::out_of_range("SpikeCoSim hart " + std::to_string(hart_id) +
                                    " is out of range");
        }
        return hart_id;
    }

    processor_t* SpikeCoSim::getHart_(CoreId core_id, HartId hart_id) const
    {
        return sim_->get_core(getHartIndex_(core_id, hart_id));
    }

    uint32_t SpikeCoSim::getXlen(CoreId core_id, HartId hart_id) const
    {
        return static_cast<uint32_t>(getHart_(core_id, hart_id)->get_xlen());
    }

    std::optional<int> SpikeCoSim::serviceHost_(Addr pc)
    {
        // One pass of the tohost handling in htif_t::run(). Spike's device list and
        // syscall proxy are private to htif_t, so only the commands bare-metal tests
        // use are supported: exit (device 0) and console output (device 1).
        const auto tohost_addr = sim_->get_tohost_addr();
        if (tohost_addr == 0)
        {
            return std::nullopt;
        }

        memif_t & mem = sim_->memif();
        const uint64_t tohost = sim_->from_target(mem.read_uint64(tohost_addr));
        if (tohost == 0)
        {
            return std::nullopt;
        }
        mem.write_uint64(tohost_addr, sim_->to_target(uint64_t(0)));

        const uint8_t device = tohost >> 56;
        const uint8_t cmd = (tohost >> 48) & 0xff;
        const uint64_t payload = tohost << 16 >> 16;

        if (device == 0 && cmd == 0 && (payload & 1))
        {
            // Same as syscall_t::handle_syscall(): the exit code is payload >> 1
            sim_->htif_exit(static_cast<int>(payload));
            return sim_->exit_code();
        }
        else if (device == 1 && cmd == 1)
        {
            // Console write (bcd_t::handle_write)
            std::cout.put(static_cast<char>(payload & 0xff));
            std::cout.flush();
            return std::nullopt;
        }
        else
        {
            std::ostringstream msg;
            msg << "SpikeCoSim does not support HTIF command 0x" << std::hex << tohost
                << " (device " << std::dec << unsigned(device) << ", command " << unsigned(cmd)
                << ") at PC 0x" << std::hex << pc;
            throw std::runtime_error(msg.str());
        }
    }

    pegasus::cosim::EventAccessor SpikeCoSim::step(CoreId core_id, HartId hart_id)
    {
        const size_t hart_idx = getHartIndex_(core_id, hart_id);
        if (workload_exit_code_)
        {
            throw std::logic_error("SpikeCoSim::step called after the workload exited");
        }

        processor_t* hart = sim_->get_core(hart_idx);
        state_t* state = hart->get_state();
        const uint32_t xlen = static_cast<uint32_t>(hart->get_xlen());

        EventBuilder event(next_euid_[hart_idx]++, core_id, hart_id);

        // Spike keeps RV32 addresses sign-extended. Record them zero-extended to XLEN,
        // like Pegasus.
        const uint64_t addr_mask = (xlen == 32) ? 0xffffffffull : ~0ull;
        const Addr pc = state->pc & addr_mask;
        const PrivMode priv = toPrivMode(state->prv);
        const reg_t minstret_before = state->minstret->read();

        // Fetch the opcode before executing it. A fetch that faults is left for step() to
        // turn into a trap, and the event gets no opcode.
        try
        {
            insn_t insn = hart->get_mmu()->load_insn(state->pc).insn;
            event.setOpcode(static_cast<Opcode>(insn.bits()), ((insn.bits() & 0x3) == 0x3) ? 4 : 2)
                .setDisassembly(hart->get_disassembler()->disassemble(insn));
        }
        catch (...)
        {
        }

        hart->step(1);

        event.setPc(pc, state->pc & addr_mask).setPrivilegeMode(priv, toPrivMode(state->prv));

        bool cause_written = false;
        uint64_t cause = 0;
        for (const auto & [key, value] : state->log_reg_write)
        {
            const uint32_t index = static_cast<uint32_t>(key >> 4);
            const std::string name = regName(key);
            switch (key & 0xf)
            {
                case SPIKE_REG_INT:
                    event.addRegisterWrite({pegasus::RegType::INTEGER, index, name},
                                           pegasus::convertToByteVector(value.v[0]), {});
                    break;
                case SPIKE_REG_FP:
                    // 64 bits: Pegasus's FP registers are 64 bits (no Q extension)
                    event.addRegisterWrite({pegasus::RegType::FLOATING_POINT, index, name},
                                           pegasus::convertToByteVector(value.v[0]), {});
                    break;
                case SPIKE_REG_VEC:
                    // Spike logs which vector register was written, not its value
                    event.addRegisterWrite({pegasus::RegType::VECTOR, index, name}, {}, {});
                    break;
                case SPIKE_REG_CSR:
                    event.addRegisterWrite({pegasus::RegType::CSR, index, name},
                                           pegasus::convertToByteVector(value.v[0]), {});
                    if (index == CSR_MCAUSE || index == CSR_SCAUSE || index == CSR_VSCAUSE)
                    {
                        cause_written = true;
                        cause = value.v[0];
                    }
                    break;
                default:
                    // SPIKE_REG_VSTATUS: vstatus is also logged as a CSR write
                    break;
            }
        }

        // A trapping instruction does not retire, so minstret does not advance. (If
        // mcountinhibit stops minstret, a software write to a cause CSR would also look
        // like a trap.)
        if (cause_written && state->minstret->read() == minstret_before)
        {
            const uint64_t interrupt_bit = uint64_t(1) << (xlen - 1);
            const bool interrupt = (cause & interrupt_bit) != 0;
            const uint64_t code = cause & (interrupt_bit - 1);
            event.setException(exceptionType(interrupt, code), code);
        }

        for (const auto & [vaddr, value, size] : state->log_mem_read)
        {
            event.addMemoryRead(pegasus::MemAccessSource::INSTRUCTION, UNKNOWN_PADDR,
                                vaddr & addr_mask, size, value);
        }
        for (const auto & [vaddr, value, size] : state->log_mem_write)
        {
            event.addMemoryWrite(pegasus::MemAccessSource::INSTRUCTION, UNKNOWN_PADDR,
                                 vaddr & addr_mask, size, value);
        }

        if (const auto exit_code = serviceHost_(pc))
        {
            workload_exit_code_ = exit_code;
            event.setWorkloadExitCode(*exit_code);
        }

        events_[hart_idx].push_back(event.build());

        // The accessor shares ownership of the event, so it stays valid after commit()
        return EventAccessor(events_[hart_idx].back());
    }

    pegasus::cosim::EventAccessor SpikeCoSim::step(CoreId core_id, HartId hart_id,
                                                   Addr override_pc)
    {
        getHart_(core_id, hart_id)->get_state()->pc = override_pc;
        return step(core_id, hart_id);
    }

    void SpikeCoSim::commit(CoreId core_id, HartId hart_id)
    {
        auto & events = events_.at(getHartIndex_(core_id, hart_id));
        if (events.empty())
        {
            throw std::logic_error("SpikeCoSim::commit: no uncommitted events");
        }
        events.pop_front();
    }

    void SpikeCoSim::commit(pegasus::cosim::EventAccessor & event)
    {
        // Commit the event and all older events
        auto & events = events_.at(getHartIndex_(event.getCoreId(), event.getHartId()));
        if (events.empty() || events.front()->getEuid() > event.getEuid() ||
            events.back()->getEuid() < event.getEuid())
        {
            throw std::logic_error("SpikeCoSim::commit: event " + std::to_string(event.getEuid()) +
                                   " is not uncommitted");
        }
        while (!events.empty() && events.front()->getEuid() <= event.getEuid())
        {
            events.pop_front();
        }
    }

    std::optional<Addr> SpikeCoSim::getTohostAddr() const
    {
        const auto addr = sim_->get_tohost_addr();
        return addr ? std::optional<Addr>(addr) : std::nullopt;
    }

    std::optional<uint64_t> SpikeCoSim::peekCsr(CoreId core_id, HartId hart_id, uint32_t csr) const
    {
        try
        {
            // get_csr(which) peeks: no side effects and no permission checks
            return getHart_(core_id, hart_id)->get_csr(static_cast<int>(csr));
        }
        catch (...)
        {
            return std::nullopt;
        }
    }

    bool SpikeCoSim::isSimulationFinished(CoreId core_id, HartId hart_id) const
    {
        getHartIndex_(core_id, hart_id);
        return workload_exit_code_.has_value();
    }

    ////////////////////////////////////////////////////////////////////////////////////////////
    // Unimplemented methods

    pegasus::cosim::EventAccessor SpikeCoSim::stepOperation(CoreId, HartId)
    {
        notImplemented("stepOperation");
    }

    pegasus::cosim::EventAccessor SpikeCoSim::stepOperation(CoreId, HartId, Addr)
    {
        notImplemented("stepOperation");
    }

    void SpikeCoSim::commitStoreWrite(pegasus::cosim::EventAccessor &)
    {
        notImplemented("commitStoreWrite");
    }

    void SpikeCoSim::commitStoreWrite(pegasus::cosim::EventAccessor &, Addr)
    {
        notImplemented("commitStoreWrite");
    }

    void SpikeCoSim::dropStoreWrite(pegasus::cosim::EventAccessor &)
    {
        notImplemented("dropStoreWrite");
    }

    void SpikeCoSim::dropStoreWrite(pegasus::cosim::EventAccessor &, Addr)
    {
        notImplemented("dropStoreWrite");
    }

    void SpikeCoSim::flush(pegasus::cosim::EventAccessor &, bool) { notImplemented("flush"); }

    pegasus::cosim::MemoryInterface* SpikeCoSim::getMemoryInterface()
    {
        notImplemented("getMemoryInterface");
    }

    void SpikeCoSim::setMemoryInterface(pegasus::cosim::MemoryInterface*)
    {
        notImplemented("setMemoryInterface");
    }

    void SpikeCoSim::readRegister(CoreId, HartId, RegId, std::vector<uint8_t> &) const
    {
        notImplemented("readRegister");
    }

    void SpikeCoSim::peekRegister(CoreId, HartId, RegId, std::vector<uint8_t> &) const
    {
        notImplemented("peekRegister");
    }

    void SpikeCoSim::writeRegister(CoreId, HartId, RegId, std::vector<uint8_t> &) const
    {
        notImplemented("writeRegister");
    }

    void SpikeCoSim::pokeRegister(CoreId, HartId, RegId, std::vector<uint8_t> &) const
    {
        notImplemented("pokeRegister");
    }

    void SpikeCoSim::readRegister(CoreId, HartId, const std::string, std::vector<uint8_t> &) const
    {
        notImplemented("readRegister");
    }

    void SpikeCoSim::peekRegister(CoreId, HartId, const std::string, std::vector<uint8_t> &) const
    {
        notImplemented("peekRegister");
    }

    void SpikeCoSim::writeRegister(CoreId, HartId, const std::string,
                                   std::vector<uint8_t> &) const
    {
        notImplemented("writeRegister");
    }

    void SpikeCoSim::pokeRegister(CoreId, HartId, const std::string, std::vector<uint8_t> &) const
    {
        notImplemented("pokeRegister");
    }

    void SpikeCoSim::readRegisterField(CoreId, HartId, const std::string, const std::string,
                                       std::vector<uint8_t> &) const
    {
        notImplemented("readRegisterField");
    }

    void SpikeCoSim::peekRegisterField(CoreId, HartId, const std::string, const std::string,
                                       std::vector<uint8_t> &) const
    {
        notImplemented("peekRegisterField");
    }

    void SpikeCoSim::writeRegisterField(CoreId, HartId, const std::string, const std::string,
                                        std::vector<uint8_t> &) const
    {
        notImplemented("writeRegisterField");
    }

    void SpikeCoSim::pokeRegisterField(CoreId, HartId, const std::string, const std::string,
                                       std::vector<uint8_t> &) const
    {
        notImplemented("pokeRegisterField");
    }

    void SpikeCoSim::setPc(CoreId, HartId, Addr) { notImplemented("setPc"); }

    Addr SpikeCoSim::getPc(CoreId, HartId) const { notImplemented("getPc"); }

    void SpikeCoSim::setPrivilegeMode(CoreId, HartId, PrivMode)
    {
        notImplemented("setPrivilegeMode");
    }

    PrivMode SpikeCoSim::getPrivilegeMode(CoreId, HartId) const
    {
        notImplemented("getPrivilegeMode");
    }

    pegasus::cosim::EventAccessor SpikeCoSim::injectInstruction(CoreId, HartId, Opcode)
    {
        notImplemented("injectInstruction");
    }

    pegasus::cosim::EventAccessor SpikeCoSim::injectInterrupt(CoreId, HartId, uint64_t)
    {
        notImplemented("injectInterrupt");
    }

    pegasus::cosim::EventAccessor SpikeCoSim::injectReset(CoreId, HartId)
    {
        notImplemented("injectReset");
    }

    uint64_t SpikeCoSim::getNumCommittedEvents(CoreId, HartId) const
    {
        notImplemented("getNumCommittedEvents");
    }

    pegasus::cosim::EventAccessor SpikeCoSim::getLastCommittedEvent(CoreId, HartId) const
    {
        notImplemented("getLastCommittedEvent");
    }

    const pegasus::cosim::EventList & SpikeCoSim::getUncommittedEvents(CoreId, HartId) const
    {
        notImplemented("getUncommittedEvents");
    }

    uint64_t SpikeCoSim::getNumUncommittedEvents(CoreId, HartId) const
    {
        notImplemented("getNumUncommittedEvents");
    }

    uint64_t SpikeCoSim::getNumUncommittedWrites(CoreId, HartId) const
    {
        notImplemented("getNumUncommittedWrites");
    }
} // namespace cosim
