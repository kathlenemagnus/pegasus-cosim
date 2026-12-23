// Pegasus co-simulation driver
//
// Runs a workload on Pegasus and Spike in lockstep through the Pegasus CoSim API,
// comparing the two models after every step and stopping at the first difference.
// Spike calls that SpikeCoSim does not implement yet are commented out.
//
// Usage: run_cosim [options] <workload> [workload args...]

#include "CoSimCompare.hpp"
#include "SpikeCoSim.hpp"
#include "cosim/PegasusCoSim.hpp"
#include "cosim/Event.hpp"
#include "cosim/EventAccessor.hpp"
#include "core/PegasusCore.hpp"
#include "core/PegasusState.hpp"
#include "sim/PegasusSim.hpp"
#include "arch/gen/supportedISA.hpp"

#include <boost/json.hpp>

#include <cstdio>
#include <cstdlib>
#include <deque>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

namespace
{
    namespace fs = std::filesystem;
    namespace json = boost::json;

    // Number of steps kept for the report on a difference
    constexpr size_t HISTORY_LENGTH = 10;

    // Pegasus parameters run_cosim sets
    const std::string PEGASUS_ISA_PARAM = "top.core*.params.isa";
    const std::string PEGASUS_ISA_FILE_PATH_PARAM = "top.core*.params.isa_file_path";
    const std::string PEGASUS_UARCH_FILE_PATH_PARAM = "top.core*.params.uarch_file_path";

    struct CoSimOptions
    {
        // Workload ELF followed by its arguments
        std::vector<std::string> workload;

        // ISA for both Pegasus and Spike (defaults to Pegasus's default ISA)
        std::string isa = std::string("rv64") + DEFAULT_ISA_STR;

        // Maximum number of steps; 0 means no limit
        uint64_t ilimit = 0;

        // Comparisons to skip
        cosim::IgnoreList ignore;

        // Where the models write their files (Pegasus database, Spike commit log)
        fs::path output_dir = ".";

        // Result file (JSON); empty for none
        fs::path result_file;

        // Pegasus parameters (e.g. top.extension.sim.enable_syscall_emulation -> true)
        std::map<std::string, std::string> pegasus_params;
    };

    void printUsage(const char* prog, std::ostream & os)
    {
        os << "Usage: " << prog << " [options] <workload> [workload args...]\n"
           << "\n"
           << "Options:\n"
           << "  --isa <isa>          ISA string for both Pegasus and Spike\n"
           << "                       (default: rv64" << DEFAULT_ISA_STR << ")\n"
           << "  -i <count>           Stop after <count> steps (default: no limit)\n"
           << "  --ignore <spec>      Skip a comparison (may be repeated, or comma-separated).\n"
           << "                       <spec> is <category> or <category>:<field>, where the\n"
           << "                       category is pc, opcode, trap, priv, reg, mem or csr.\n"
           << "                       Examples: csr:mcycle, reg:x5, mem\n"
           << "  --output-dir <dir>   Directory for the Pegasus database, Spike commit log and\n"
           << "                       result file (default: current directory)\n"
           << "  --result <file>      Write the result as JSON (default: result.json in\n"
           << "                       --output-dir when that is given)\n"
           << "  -p <param> <value>   Set a Pegasus parameter (may be repeated). Use --isa,\n"
           << "                       not -p, to set the ISA\n"
           << "  -h, --help           Print this message\n"
           << "\n"
           << "Exit status: 0 if the models matched and the workload passed (or the step\n"
           << "limit was reached), 1 otherwise.\n";
    }

    [[noreturn]] void usageError(const char* prog, const std::string & msg)
    {
        std::cerr << "ERROR: " << msg << "\n\n";
        printUsage(prog, std::cerr);
        std::exit(EXIT_FAILURE);
    }

    bool endsWith(const std::string & str, const std::string & suffix)
    {
        return str.size() >= suffix.size() &&
               str.compare(str.size() - suffix.size(), suffix.size(), suffix) == 0;
    }

    CoSimOptions parseArgs(int argc, char** argv)
    {
        const char* prog = argv[0];
        CoSimOptions opts;
        bool output_dir_given = false;

        auto value_of = [&](int & i, const std::string & what) -> std::string
        {
            if (i + 1 >= argc)
            {
                usageError(prog, argv[i] + std::string(" requires ") + what);
            }
            return argv[++i];
        };

        int i = 1;
        for (; i < argc; ++i)
        {
            const std::string arg = argv[i];
            if (arg == "-h" || arg == "--help")
            {
                printUsage(prog, std::cout);
                std::exit(EXIT_SUCCESS);
            }
            else if (arg == "--isa")
            {
                opts.isa = value_of(i, "an ISA string");
            }
            else if (arg == "-i")
            {
                const std::string count = value_of(i, "a step count");
                size_t pos = 0;
                try
                {
                    opts.ilimit = std::stoull(count, &pos, 0);
                }
                catch (const std::exception &)
                {
                    pos = 0;
                }
                if (pos == 0 || pos != count.size() || count[0] == '-')
                {
                    usageError(prog, "Invalid step count for -i: " + count);
                }
            }
            else if (arg == "--ignore")
            {
                std::istringstream specs(value_of(i, "a comparison to ignore"));
                std::string spec;
                while (std::getline(specs, spec, ','))
                {
                    if (spec.empty())
                    {
                        continue;
                    }
                    try
                    {
                        opts.ignore.add(spec);
                    }
                    catch (const std::invalid_argument & ex)
                    {
                        usageError(prog, ex.what());
                    }
                }
            }
            else if (arg == "--output-dir")
            {
                opts.output_dir = value_of(i, "a directory");
                output_dir_given = true;
            }
            else if (arg == "--result")
            {
                opts.result_file = value_of(i, "a file name");
            }
            else if (arg == "-p")
            {
                if (i + 2 >= argc)
                {
                    usageError(prog, "-p requires a parameter name and a value");
                }
                const std::string param = argv[i + 1];
                if (endsWith(param, ".params.isa"))
                {
                    // Setting the ISA for Pegasus alone would make the models disagree
                    usageError(prog, "Use --isa instead of -p " + param);
                }
                opts.pegasus_params[param] = argv[i + 2];
                i += 2;
            }
            else if (arg == "--")
            {
                ++i;
                break;
            }
            else if (!arg.empty() && arg[0] == '-')
            {
                usageError(prog, "Unknown option: " + arg);
            }
            else
            {
                // First positional argument is the workload
                break;
            }
        }

        // Everything from the workload onward belongs to the workload
        for (; i < argc; ++i)
        {
            opts.workload.emplace_back(argv[i]);
        }

        if (opts.workload.empty())
        {
            usageError(prog, "No workload given");
        }

        if (opts.result_file.empty() && output_dir_given)
        {
            opts.result_file = opts.output_dir / "result.json";
        }

        return opts;
    }

    std::string toHex(uint64_t value)
    {
        std::ostringstream os;
        os << "0x" << std::hex << value;
        return os.str();
    }

    // One step of both models, kept for the report on a difference
    struct StepRecord
    {
        struct ModelStep
        {
            pegasus::Addr pc = 0;
            pegasus::Addr next_pc = 0;
            std::optional<pegasus::Opcode> opcode;
            std::string disassembly;
        };

        uint64_t step = 0;
        ModelStep pegasus;
        ModelStep spike;

        static ModelStep fromEvent(const pegasus::cosim::Event & event)
        {
            ModelStep model_step;
            model_step.pc = event.getPc();
            model_step.next_pc = event.getNextPc();
            if (event.getOpcode() != std::numeric_limits<pegasus::Opcode>::max())
            {
                model_step.opcode = event.getOpcode();
            }
            model_step.disassembly = event.getDisassemblyStr();
            return model_step;
        }
    };

    json::object toJson(const StepRecord::ModelStep & model_step)
    {
        json::object obj;
        obj["pc"] = toHex(model_step.pc);
        obj["next_pc"] = toHex(model_step.next_pc);
        obj["opcode"] = model_step.opcode ? json::value(toHex(*model_step.opcode)) : nullptr;
        obj["disasm"] = model_step.disassembly;
        return obj;
    }

    void printModelStep(std::ostream & os, const char* model, const StepRecord::ModelStep & ms)
    {
        os << model << std::hex << std::setfill('0') << std::setw(16) << ms.pc << "  ";
        if (ms.opcode)
        {
            os << std::setw(8) << *ms.opcode;
        }
        else
        {
            os << "  none  ";
        }
        os << "  -> " << std::setw(16) << ms.next_pc << "  " << ms.disassembly << std::dec
           << std::setfill(' ') << "\n";
    }

    // Write JSON with two-space indentation
    void prettyPrint(std::ostream & os, const json::value & value, int indent = 0)
    {
        const std::string pad(indent, ' ');
        const std::string inner(indent + 2, ' ');
        if (value.is_object())
        {
            const auto & obj = value.as_object();
            if (obj.empty())
            {
                os << "{}";
                return;
            }
            os << "{\n";
            for (auto it = obj.begin(); it != obj.end(); ++it)
            {
                os << inner << json::serialize(it->key()) << ": ";
                prettyPrint(os, it->value(), indent + 2);
                os << (std::next(it) != obj.end() ? ",\n" : "\n");
            }
            os << pad << "}";
        }
        else if (value.is_array())
        {
            const auto & arr = value.as_array();
            if (arr.empty())
            {
                os << "[]";
                return;
            }
            os << "[\n";
            for (size_t i = 0; i < arr.size(); ++i)
            {
                os << inner;
                prettyPrint(os, arr[i], indent + 2);
                os << (i + 1 < arr.size() ? ",\n" : "\n");
            }
            os << pad << "]";
        }
        else
        {
            os << json::serialize(value);
        }
    }

    // Overall outcome of a run
    enum class Status
    {
        MATCH,         // Both workloads finished with the same exit code, no differences
        LIMIT,         // Step limit reached with no differences
        MISMATCH,      // The models differed on a step
        EXIT_DIFF,     // Exit codes differ, or only one workload finished
        PEGASUS_ERROR, // Pegasus threw an exception
        SPIKE_ERROR,   // Spike threw an exception
        ERROR          // Any other error
    };

    const char* toString(Status status)
    {
        switch (status)
        {
            case Status::MATCH:
                return "MATCH";
            case Status::LIMIT:
                return "LIMIT";
            case Status::MISMATCH:
                return "MISMATCH";
            case Status::EXIT_DIFF:
                return "EXIT_DIFF";
            case Status::PEGASUS_ERROR:
                return "PEGASUS_ERROR";
            case Status::SPIKE_ERROR:
                return "SPIKE_ERROR";
            case Status::ERROR:
                return "ERROR";
        }
        return "ERROR";
    }

    // An exception from one of the models
    struct ModelError : std::runtime_error
    {
        ModelError(Status status, const std::string & msg) : std::runtime_error(msg), status(status)
        {
        }

        Status status;
    };

    // Run f(), turning any exception into a ModelError for the given model
    template <typename F> auto callModel(Status error_status, const char* model, F && f)
    {
        try
        {
            return f();
        }
        catch (const ModelError &)
        {
            throw;
        }
        catch (const std::exception & ex)
        {
            throw ModelError(error_status, std::string(model) + ": " + ex.what());
        }
    }

    struct RunResult
    {
        Status status = Status::ERROR;
        std::string message;
        uint64_t steps = 0;
        std::optional<int> pegasus_exit_code;
        std::optional<int> spike_exit_code;
        std::optional<cosim::Mismatch> mismatch;
        std::deque<StepRecord> history;
    };

    json::object toJson(const CoSimOptions & opts, const RunResult & result)
    {
        json::object obj;
        json::array workload;
        for (const auto & arg : opts.workload)
        {
            workload.emplace_back(arg);
        }
        json::array ignore;
        for (const auto & spec : opts.ignore.getSpecs())
        {
            ignore.emplace_back(spec);
        }

        obj["workload"] = std::move(workload);
        obj["isa"] = opts.isa;
        obj["ilimit"] = opts.ilimit;
        obj["ignore"] = std::move(ignore);
        obj["status"] = toString(result.status);
        obj["message"] = result.message;
        obj["steps"] = result.steps;

        json::object exit_codes;
        exit_codes["pegasus"] =
            result.pegasus_exit_code ? json::value(*result.pegasus_exit_code) : nullptr;
        exit_codes["spike"] =
            result.spike_exit_code ? json::value(*result.spike_exit_code) : nullptr;
        obj["exit_code"] = std::move(exit_codes);

        if (result.mismatch)
        {
            json::object mismatch;
            mismatch["step"] = result.steps;
            mismatch["category"] = cosim::toString(result.mismatch->category);
            mismatch["field"] = result.mismatch->field;
            mismatch["pegasus"] = result.mismatch->pegasus_value;
            mismatch["spike"] = result.mismatch->spike_value;
            obj["mismatch"] = std::move(mismatch);
        }
        else
        {
            obj["mismatch"] = nullptr;
        }

        json::array history;
        for (const auto & record : result.history)
        {
            json::object step;
            step["step"] = record.step;
            step["pegasus"] = toJson(record.pegasus);
            step["spike"] = toJson(record.spike);
            history.emplace_back(std::move(step));
        }
        obj["history"] = std::move(history);
        return obj;
    }

    void writeResult(const CoSimOptions & opts, const RunResult & result)
    {
        if (opts.result_file.empty())
        {
            return;
        }
        std::ofstream out(opts.result_file);
        if (!out)
        {
            std::cerr << "ERROR: cannot write result file " << opts.result_file << std::endl;
            return;
        }
        prettyPrint(out, toJson(opts, result));
        out << "\n";
    }

    void printResult(const RunResult & result)
    {
        if (result.mismatch)
        {
            std::cout << "MISMATCH at step " << result.steps << ": " << *result.mismatch << "\n";
        }
        if (!result.message.empty())
        {
            std::cout << result.message << "\n";
        }
        if (result.status != Status::MATCH && result.status != Status::LIMIT &&
            !result.history.empty())
        {
            std::cout << "Last " << result.history.size() << " steps:\n";
            for (const auto & record : result.history)
            {
                std::cout << "  step " << record.step << "\n";
                printModelStep(std::cout, "    Pegasus: ", record.pegasus);
                printModelStep(std::cout, "    Spike:   ", record.spike);
            }
        }
        std::cout << "Status: " << toString(result.status) << std::endl;
    }

    // Reads a Pegasus CSR without side effects. Returns nothing if Pegasus does not have
    // (or has disabled) the CSR.
    cosim::CsrReader makePegasusCsrReader(const pegasus::cosim::PegasusCoSim & cosim,
                                          pegasus::CoreId core_id, pegasus::HartId hart_id)
    {
        pegasus::PegasusState* state =
            cosim.getPegasusSim().getPegasusCore(core_id)->getPegasusState(hart_id);
        return [state](uint32_t csr) -> std::optional<uint64_t>
        {
            auto* csr_set = state->getCsrRegisterSet();
            if (csr >= csr_set->getNumRegisters() || !state->isRegEnabled(csr))
            {
                return std::nullopt;
            }
            sparta::Register* reg = csr_set->getRegister(csr);
            if (!reg)
            {
                return std::nullopt;
            }
            std::vector<uint8_t> bytes(reg->getNumBytes());
            reg->peek(bytes.data(), bytes.size(), 0);
            uint64_t value = 0;
            for (size_t i = 0; i < std::min<size_t>(bytes.size(), 8); ++i)
            {
                value |= uint64_t(bytes[i]) << (8 * i);
            }
            return value;
        };
    }
} // namespace

int main(int argc, char** argv)
{
    CoSimOptions opts = parseArgs(argc, argv);

    std::error_code ec;
    fs::create_directories(opts.output_dir, ec);
    if (ec)
    {
        std::cerr << "ERROR: cannot create output directory " << opts.output_dir << ": "
                  << ec.message() << std::endl;
        return EXIT_FAILURE;
    }

    // Pegasus finds its ISA and uarch description files relative to the current directory
    // unless told otherwise. Point it at the source tree so run_cosim works from anywhere.
    opts.pegasus_params[PEGASUS_ISA_PARAM] = opts.isa;
    opts.pegasus_params.try_emplace(PEGASUS_ISA_FILE_PATH_PARAM, PEGASUS_ISA_JSON_DIR);
    opts.pegasus_params.try_emplace(PEGASUS_UARCH_FILE_PATH_PARAM, PEGASUS_ARCH_DIR);

    // Single core, single hart for now
    const pegasus::CoreId core_id = 0;
    const pegasus::HartId hart_id = 0;

    RunResult result;
    std::unique_ptr<pegasus::cosim::PegasusCoSim> pegasus_cosim;
    std::unique_ptr<cosim::SpikeCoSim> spike_cosim;
    uint64_t pegasus_committed = 0;

    try
    {
        // run_cosim enforces the step limit for both models, so Pegasus gets no limit
        const uint64_t pegasus_ilimit = 0;
        const std::vector<std::vector<std::string>> pegasus_loggers;
        const std::string pegasus_db = (opts.output_dir / "pegasus-cosim.db").string();
        pegasus_cosim = callModel(Status::PEGASUS_ERROR, "Pegasus", [&] {
            return std::make_unique<pegasus::cosim::PegasusCoSim>(
                pegasus_ilimit, std::vector<std::vector<std::string>>{opts.workload},
                opts.pegasus_params, pegasus_loggers, pegasus_db);
        });

        const std::string spike_log = (opts.output_dir / "spike-cosim.log").string();
        spike_cosim = callModel(Status::SPIKE_ERROR, "Spike", [&] {
            return std::make_unique<cosim::SpikeCoSim>(
                std::vector<std::vector<std::string>>{opts.workload}, opts.isa, "MSU", 1,
                spike_log);
        });

        cosim::CompareContext compare_context;
        compare_context.pegasus_csr = makePegasusCsrReader(*pegasus_cosim, core_id, hart_id);
        compare_context.spike_csr = [&spike_cosim](uint32_t csr)
        { return spike_cosim->peekCsr(core_id, hart_id, csr); };
        compare_context.ignore = &opts.ignore;
        compare_context.tohost_addr = spike_cosim->getTohostAddr();

        // Step both models one instruction at a time until they differ, either workload
        // exits or the step limit is reached
        bool pegasus_finished = false;
        bool spike_finished = false;
        while (!pegasus_finished && !spike_finished &&
               (opts.ilimit == 0 || result.steps < opts.ilimit))
        {
            ++result.steps;
            StepRecord record;
            record.step = result.steps;

            pegasus::cosim::EventAccessor event = callModel(
                Status::PEGASUS_ERROR, "Pegasus", [&] { return pegasus_cosim->step(core_id, hart_id); });
            const pegasus::cosim::Event & pegasus_event = *event.get();
            record.pegasus = StepRecord::fromEvent(pegasus_event);

            // Spike's accessor holds its event, so the event stays valid after commit()
            pegasus::cosim::EventAccessor spike_accessor = callModel(
                Status::SPIKE_ERROR, "Spike", [&] { return spike_cosim->step(core_id, hart_id); });
            const pegasus::cosim::Event & spike_event = *spike_accessor.get();
            record.spike = StepRecord::fromEvent(spike_event);

            result.history.push_back(std::move(record));
            if (result.history.size() > HISTORY_LENGTH)
            {
                result.history.pop_front();
            }

            compare_context.xlen = spike_cosim->getXlen(core_id, hart_id);
            result.mismatch = cosim::compareEvents(pegasus_event, spike_event, compare_context);

            callModel(Status::PEGASUS_ERROR, "Pegasus", [&] { pegasus_cosim->commit(event); });
            ++pegasus_committed;
            spike_cosim->commit(spike_accessor);

            if (result.mismatch)
            {
                break;
            }

            pegasus_finished = pegasus_cosim->isSimulationFinished(core_id, hart_id);
            spike_finished = spike_cosim->isSimulationFinished(core_id, hart_id);
        }

        if (pegasus_finished)
        {
            result.pegasus_exit_code =
                pegasus_cosim->getLastCommittedEvent(core_id, hart_id)->getWorkloadExitCode();
        }
        result.spike_exit_code = spike_cosim->getWorkloadExitCode();

        std::ostringstream msg;
        if (result.mismatch)
        {
            result.status = Status::MISMATCH;
        }
        else if (pegasus_finished && spike_finished)
        {
            msg << "Both workloads finished after " << result.steps << " steps. Exit codes: Pegasus "
                << *result.pegasus_exit_code << ", Spike " << *result.spike_exit_code;
            result.status = (*result.pegasus_exit_code == *result.spike_exit_code)
                                ? Status::MATCH
                                : Status::EXIT_DIFF;
        }
        else if (pegasus_finished || spike_finished)
        {
            msg << (pegasus_finished ? "Pegasus" : "Spike") << " finished after " << result.steps
                << " steps but " << (pegasus_finished ? "Spike" : "Pegasus") << " did not";
            result.status = Status::EXIT_DIFF;
        }
        else
        {
            msg << "Stopped at the step limit of " << opts.ilimit;
            result.status = Status::LIMIT;
        }
        result.message = msg.str();
    }
    catch (const ModelError & ex)
    {
        result.status = ex.status;
        result.message = "Exception on step " + std::to_string(result.steps) + ": " + ex.what();
    }
    catch (const std::exception & ex)
    {
        result.status = Status::ERROR;
        result.message = "Exception on step " + std::to_string(result.steps) + ": " + ex.what();
    }

    const bool passed =
        (result.status == Status::MATCH && result.pegasus_exit_code == 0) ||
        result.status == Status::LIMIT;
    const int exit_status = passed ? EXIT_SUCCESS : EXIT_FAILURE;

    printResult(result);
    writeResult(opts, result);

    if (pegasus_cosim)
    {
        if (pegasus_committed == 0)
        {
            // PegasusCoSim::finish() crashes when no events were committed, and destroying
            // it without finish() aborts. The result is already written, so exit without
            // tearing Pegasus down.
            std::cout.flush();
            std::cerr.flush();
            std::_Exit(exit_status);
        }

        // Flush the event pipeline and shut down the SimDB threads. Required before
        // destruction.
        pegasus_cosim->finish();
    }
    // spike_cosim->finish();

    return exit_status;
}
