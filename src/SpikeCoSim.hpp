#pragma once

#include "cosim/CoSimApi.hpp"

#include <cinttypes>
#include <deque>
#include <memory>
#include <optional>
#include <string>
#include <vector>

// Spike types are forward declared so that Spike's headers (and its copy of
// softfloat) stay out of any translation unit that also includes Pegasus.
class abstract_mem_t;
class cfg_t;
class sim_t;
class processor_t;

namespace cosim
{
    using pegasus::Addr;
    using pegasus::CoreId;
    using pegasus::HartId;
    using pegasus::Opcode;
    using pegasus::OpcodeSize;
    using pegasus::PrivMode;
    using pegasus::RegId;

    /**
     * \struct SpikeEvent
     *
     * \brief Result of executing one instruction on Spike
     *
     * pegasus::cosim::Event can only be filled in by Pegasus classes, and
     * pegasus::cosim::EventAccessor can only read events from Pegasus's event
     * pipeline. Until the CoSim API is separated from Pegasus, SpikeCoSim
     * records its events with this struct.
     */
    struct SpikeEvent
    {
        struct RegWrite
        {
            // Spike register key: (register index << 4) | register type, where
            // the type is 0 = int, 1 = fp, 2 = vector, 3 = vector hint, 4 = CSR
            uint64_t key = 0;
            // Register name, e.g. "x5", "f3", "v2" or "mstatus"
            std::string name;
            // 128-bit value (FP registers use both halves)
            uint64_t value[2] = {0, 0};
        };

        struct MemAccess
        {
            Addr vaddr = 0;
            uint64_t value = 0;
            uint8_t size = 0;
        };

        uint64_t euid = 0;
        CoreId core_id = 0;
        HartId hart_id = 0;

        Addr pc = 0;
        Addr next_pc = 0;
        Opcode opcode = 0;
        OpcodeSize opcode_size = 0;
        bool opcode_valid = false;
        std::string disassembly;

        // XLEN the instruction executed with (32 or 64)
        uint32_t xlen = 64;

        uint64_t priv = 0;
        uint64_t next_priv = 0;

        // Trap taken on this step. Detected when the instruction did not retire (minstret
        // did not advance) and Spike wrote mcause, scause or vscause.
        bool trapped = false;
        bool trap_interrupt = false;
        uint64_t trap_code = 0; // Cause without the interrupt bit

        std::vector<RegWrite> reg_writes;
        std::vector<MemAccess> mem_reads;
        std::vector<MemAccess> mem_writes;

        // Set on the event whose tohost write ended the workload
        std::optional<int> workload_exit_code;
    };

    std::ostream & operator<<(std::ostream & os, const SpikeEvent & event);

    /**
     * \class SpikeCoSim
     *
     * \brief Spike implementation of the Pegasus CoSim API
     *
     * Implemented so far: the constructor, step(), commit() and isSimulationFinished().
     * All other API methods throw std::logic_error.
     */
    class SpikeCoSim : public pegasus::cosim::CoSim
    {
      public:
        /**
         * \param workload  Workload and its arguments. Spike loads one program for all harts,
         *                  so only one workload is supported.
         * \param isa       Spike ISA string (Spike's --isa)
         * \param priv      Supported privilege modes (Spike's --priv)
         * \param num_harts Number of harts (single core)
         * \param log_file  File that receives Spike's commit log
         */
        SpikeCoSim(const std::vector<std::vector<std::string>> & workload,
                   const std::string & isa = "rv64imafdc_zicntr_zihpm",
                   const std::string & priv = "MSU", size_t num_harts = 1,
                   const std::string & log_file = "spike-cosim.log");

        ~SpikeCoSim() noexcept;

        // Not part of the CoSim API; mirrors PegasusCoSim::finish()
        void finish();

        /// Workload exit code, once the workload has written its exit code to tohost
        std::optional<int> getWorkloadExitCode() const { return workload_exit_code_; }

        /// Get the Spike record for an event returned by step() that has not been committed
        const SpikeEvent & getSpikeEvent(const pegasus::cosim::EventAccessor & event) const;

        /// HTIF tohost address of the workload, if it has one
        std::optional<Addr> getTohostAddr() const;

        /// Read a CSR without side effects. Returns nothing if Spike does not have the CSR.
        std::optional<uint64_t> peekCsr(CoreId core_id, HartId hart_id, uint32_t csr) const;

        // Implemented PegasusCoSim methods
        pegasus::cosim::EventAccessor step(CoreId core_id, HartId hart_id) override final;
        pegasus::cosim::EventAccessor step(CoreId core_id, HartId hart_id,
                                           Addr override_pc) override final;
        void commit(CoreId core_id, HartId hart_id) override final;
        void commit(pegasus::cosim::EventAccessor & event) override final;

        bool isSimulationFinished(CoreId core_id, HartId hart_id) const override final;

        // Unimplemented methods
        pegasus::cosim::EventAccessor stepOperation(CoreId core_id, HartId hart_id) override final;
        pegasus::cosim::EventAccessor stepOperation(CoreId core_id, HartId hart_id,
                                                    Addr override_pc) override final;
        void commitStoreWrite(pegasus::cosim::EventAccessor & event) override final;
        void commitStoreWrite(pegasus::cosim::EventAccessor & event, Addr paddr) override final;
        void dropStoreWrite(pegasus::cosim::EventAccessor & event) override final;
        void dropStoreWrite(pegasus::cosim::EventAccessor & event, Addr paddr) override final;
        void flush(pegasus::cosim::EventAccessor & event,
                   bool flush_younger_only = false) override final;
        pegasus::cosim::MemoryInterface* getMemoryInterface() override final;
        void setMemoryInterface(pegasus::cosim::MemoryInterface* mem_if) override final;
        void readRegister(CoreId core_id, HartId hart_id, RegId reg,
                          std::vector<uint8_t> & buffer) const override final;
        void peekRegister(CoreId core_id, HartId hart_id, RegId reg,
                          std::vector<uint8_t> & buffer) const override final;
        void writeRegister(CoreId core_id, HartId hart_id, RegId reg,
                           std::vector<uint8_t> & buffer) const override final;
        void pokeRegister(CoreId core_id, HartId hart_id, RegId reg,
                          std::vector<uint8_t> & buffer) const override final;
        void readRegister(CoreId core_id, HartId hart_id, const std::string reg_name,
                          std::vector<uint8_t> & buffer) const override final;
        void peekRegister(CoreId core_id, HartId hart_id, const std::string reg_name,
                          std::vector<uint8_t> & buffer) const override final;
        void writeRegister(CoreId core_id, HartId hart_id, const std::string reg_name,
                           std::vector<uint8_t> & buffer) const override final;
        void pokeRegister(CoreId core_id, HartId hart_id, const std::string reg_name,
                          std::vector<uint8_t> & buffer) const override final;
        void readRegisterField(CoreId core_id, HartId hart_id, const std::string reg_name,
                               const std::string field_name,
                               std::vector<uint8_t> & buffer) const override final;
        void peekRegisterField(CoreId core_id, HartId hart_id, const std::string reg_name,
                               const std::string field_name,
                               std::vector<uint8_t> & buffer) const override final;
        void writeRegisterField(CoreId core_id, HartId hart_id, const std::string reg_name,
                                const std::string field_name,
                                std::vector<uint8_t> & buffer) const override final;
        void pokeRegisterField(CoreId core_id, HartId hart_id, const std::string reg_name,
                               const std::string field_name,
                               std::vector<uint8_t> & buffer) const override final;
        void setPc(CoreId core_id, HartId hart_id, Addr pc) override final;
        Addr getPc(CoreId core_id, HartId hart_id) const override final;
        void setPrivilegeMode(CoreId core_id, HartId hart_id, PrivMode priv_mode) override final;
        PrivMode getPrivilegeMode(CoreId core_id, HartId hart_id) const override final;
        pegasus::cosim::EventAccessor injectInstruction(CoreId core_id, HartId hart_id,
                                                        Opcode opcode) override final;
        pegasus::cosim::EventAccessor injectInterrupt(CoreId core_id, HartId hart_id,
                                                      uint64_t interrupt_code) override final;
        pegasus::cosim::EventAccessor injectReset(CoreId core_id, HartId hart_id) override final;
        uint64_t getNumCommittedEvents(CoreId core_id, HartId hart_id) const override final;
        pegasus::cosim::EventAccessor getLastCommittedEvent(CoreId core_id,
                                                            HartId hart_id) const override final;
        const pegasus::cosim::EventList & getUncommittedEvents(CoreId core_id,
                                                               HartId hart_id) const override final;
        uint64_t getNumUncommittedEvents(CoreId core_id, HartId hart_id) const override final;
        uint64_t getNumUncommittedWrites(CoreId core_id, HartId hart_id) const override final;

      private:
        // Map a (core, hart) pair to a Spike processor index
        size_t getHartIndex_(CoreId core_id, HartId hart_id) const;
        processor_t* getHart_(CoreId core_id, HartId hart_id) const;

        // Handle a pending HTIF tohost command (workload exit, console output)
        void serviceHost_(SpikeEvent & event);

        // Spike configuration. cfg_t points at isa_ and priv_, and sim_t points at cfg_, so
        // these are declared (and destroyed after) sim_.
        const std::string isa_;
        const std::string priv_;
        std::unique_ptr<cfg_t> cfg_;

        // Spike's memories. sim_t does not take ownership of them.
        std::vector<std::unique_ptr<abstract_mem_t>> mems_;

        // The Spike simulator
        std::unique_ptr<sim_t> sim_;

        // Number of harts (single core)
        const size_t num_harts_;

        // Next event unique ID for each hart
        std::vector<uint64_t> next_euid_;

        // Stepped events that have not been committed, for each hart
        std::vector<std::deque<SpikeEvent>> events_;

        // Set when the workload exits through tohost (shared by all harts)
        std::optional<int> workload_exit_code_;
    };
} // namespace cosim
