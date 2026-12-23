#pragma once

#include "cosim/CoSimApi.hpp"
#include "cosim/Event.hpp"

#include <cinttypes>
#include <deque>
#include <limits>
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
    using pegasus::PrivMode;
    using pegasus::RegId;

    /**
     * \class SpikeCoSim
     *
     * \brief Spike implementation of the Pegasus CoSim API
     *
     * step() returns an EventAccessor that holds a pegasus::cosim::Event built with
     * pegasus::cosim::EventBuilder from Spike's commit log. Compared with Pegasus's events:
     * - Opcode and disassembly are not set when the instruction fetch faulted.
     * - A trap sets the exception type (FAULT, SYSTEM_CALL or INTERRUPT) and the cause without
     *   the interrupt bit. The previous exception code is not set.
     * - Register writes have no previous value. Vector register writes have no value: Spike's
     *   commit log only records which vector register was written.
     * - Memory accesses are all INSTRUCTION accesses with a virtual address. Spike's commit log
     *   has no physical address, so the paddr is set to SpikeCoSim::UNKNOWN_PADDR.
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

        /// Physical address of the memory accesses in Spike's events (not logged by Spike)
        static constexpr Addr UNKNOWN_PADDR = std::numeric_limits<Addr>::max();

        // Not part of the CoSim API; mirrors PegasusCoSim::finish()
        void finish();

        /// Workload exit code, once the workload has written its exit code to tohost
        std::optional<int> getWorkloadExitCode() const { return workload_exit_code_; }

        /// Current XLEN of a hart (32 or 64)
        uint32_t getXlen(CoreId core_id, HartId hart_id) const;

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

        // Handle a pending HTIF tohost command (workload exit, console output) after the
        // instruction at pc. Returns the workload's exit code if it exited.
        std::optional<int> serviceHost_(Addr pc);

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
        std::vector<std::deque<std::shared_ptr<const pegasus::cosim::Event>>> events_;

        // Set when the workload exits through tohost (shared by all harts)
        std::optional<int> workload_exit_code_;
    };
} // namespace cosim
