#pragma once

#include "cosim/Event.hpp"

#include <functional>
#include <optional>
#include <ostream>
#include <string>
#include <vector>

namespace cosim
{
    /**
     * \struct Mismatch
     *
     * \brief First difference found between a Pegasus event and a Spike event for the same
     *        step
     */
    struct Mismatch
    {
        // Kind of difference. Checked in this order, and the first one found is reported.
        enum class Category
        {
            PC,     // "pc":     PC at the start of the step, or the next PC
            OPCODE, // "opcode": instruction fetched
            TRAP,   // "trap":   whether the step trapped, and the cause
            PRIV,   // "priv":   privilege mode after the step
            REG,    // "reg":    integer and FP register writes
            MEM,    // "mem":    memory writes made by the instruction
            CSR,    // "csr":    values of CSRs written by either model
        };

        Category category;
        std::string field;         // What differed, e.g. "next_pc", "cause", "x5", "mstatus"
        std::string pegasus_value; // Formatted for printing
        std::string spike_value;
    };

    const char* toString(Mismatch::Category category);
    std::optional<Mismatch::Category> categoryFromString(const std::string & name);

    std::ostream & operator<<(std::ostream & os, const Mismatch & mismatch);

    /**
     * \class IgnoreList
     *
     * \brief Comparisons to skip, given as "<category>" or "<category>:<field>"
     *
     * For example "csr:mcycle" skips the mcycle CSR, "reg:x5" skips x5 and "mem" skips all
     * memory write comparisons.
     */
    class IgnoreList
    {
      public:
        /// Add an entry. Throws std::invalid_argument for an unknown category.
        void add(const std::string & spec);

        bool ignores(Mismatch::Category category, const std::string & field) const;

        const std::vector<std::string> & getSpecs() const { return specs_; }

      private:
        struct Entry
        {
            Mismatch::Category category;
            std::string field; // Empty: the whole category
        };

        std::vector<Entry> entries_;
        std::vector<std::string> specs_;
    };

    /// Reads a CSR's current value from a model. Returns nothing if the model lacks the CSR.
    using CsrReader = std::function<std::optional<uint64_t>(uint32_t csr)>;

    struct CompareContext
    {
        CsrReader pegasus_csr;
        CsrReader spike_csr;
        const IgnoreList* ignore = nullptr;

        // XLEN of the step (32 or 64). Integer register and CSR values are compared at XLEN
        // (Spike sign-extends RV32 values to 64 bits).
        uint32_t xlen = 64;

        // HTIF tohost address. Pegasus records the value of a write here after its HTIF
        // device has cleared it, so the value is not compared (the exit codes are).
        std::optional<pegasus::Addr> tohost_addr;
    };

    /**
     * \brief Compare the Pegasus and Spike events for one step
     * \return The first difference, or nothing if the events match
     *
     * Both events are pegasus::cosim::Events: Spike's are built by SpikeCoSim with
     * pegasus::cosim::EventBuilder. Vector registers are not compared. Pegasus does not record
     * whether a trap was an interrupt, so only trap cause numbers are compared.
     */
    std::optional<Mismatch> compareEvents(const pegasus::cosim::Event & pegasus_event,
                                          const pegasus::cosim::Event & spike_event,
                                          const CompareContext & context);
} // namespace cosim
