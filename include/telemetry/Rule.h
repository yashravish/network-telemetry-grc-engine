// Rule.h - the detection-rule interface. New rules only need to implement this
// and be constructed in main(); the pipeline code does not change.
#pragma once

#include "telemetry/FlowTable.h"
#include "telemetry/Finding.h"
#include "telemetry/Packet.h"
#include <memory>
#include <string>
#include <vector>

namespace ntg {

class Rule {
public:
    virtual ~Rule() = default;

    virtual const std::string& id() const = 0;
    virtual const std::string& name() const = 0;

    // Called on every packet that reaches a worker. Returns zero-or-more findings.
    // Implementations must be thread-safe when invoked concurrently across workers.
    virtual std::vector<Finding> on_packet(const Packet& p, const FlowState& flow) = 0;
};

using RulePtr = std::shared_ptr<Rule>;

} // namespace ntg
