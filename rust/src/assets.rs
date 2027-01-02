//! Files compiled into the program. They are the same files the Python package uses, so
//! there is one definition of every rule and check.

macro_rules! package {
    ($path:literal) => {
        include_str!(concat!("../../skill/secureflow/scripts/secureflow_gate/", $path))
    };
}

pub const RULEPACK_BASE: &str = package!("rulepacks/base.json");
pub const RULEPACK_CSHARP: &str = package!("rulepacks/csharp-aspnetcore.json");
pub const CHECKS: &str = package!("data/checks.json");
pub const MITRE: &str = package!("data/mitre-mapping.json");
pub const INCIDENT: [(&str, &str); 3] = [
    ("incident-response-template.md", package!("data/incident/incident-response-template.md")),
    ("ioc-template.md", package!("data/incident/ioc-template.md")),
    ("timeline-template.md", package!("data/incident/timeline-template.md")),
];

/// The files of one state of the demo. Packaged names use a `dot-` prefix because installers
/// skip dotfiles.
macro_rules! demo_state {
    ($state:literal) => {
        &[
            ("agent/CLAUDE.md", demo_state!($state, "agent/CLAUDE.md")),
            ("agent/.claude/settings.json", demo_state!($state, "agent/dot-claude/settings.json")),
            ("agent/.mcp.json", demo_state!($state, "agent/dot-mcp.json")),
            ("app/CreateOrderRequest.cs", demo_state!($state, "app/CreateOrderRequest.cs")),
            ("app/OrderRepository.cs", demo_state!($state, "app/OrderRepository.cs")),
            ("app/OrdersController.cs", demo_state!($state, "app/OrdersController.cs")),
            ("app/Program.cs", demo_state!($state, "app/Program.cs")),
            ("app/appsettings.json", demo_state!($state, "app/appsettings.json")),
            ("infrastructure/pfsense.xml", demo_state!($state, "infrastructure/pfsense.xml")),
            ("siem/ossec.conf", demo_state!($state, "siem/ossec.conf")),
        ]
    };
    ($state:literal, $path:literal) => {
        include_str!(concat!("../../skill/secureflow/scripts/secureflow_gate/data/demo/", $state, "/", $path))
    };
}

/// Files that both states of the demo workspace share.
pub const DEMO: &[(&str, &str)] = &[
    ("README.md", package!("data/demo/README.md")),
    ("secureflow.json", package!("data/demo/secureflow.json")),
    ("agent-policy.json", package!("data/demo/agent-policy.json")),
];
pub const DEMO_BEFORE: &[(&str, &str)] = demo_state!("before");
pub const DEMO_AFTER: &[(&str, &str)] = demo_state!("after");

pub const CONSOLE_PAGE: &str = package!("web/static/index.html");
pub const CONSOLE_SCRIPT: &str = package!("web/static/app.js");
pub const CONSOLE_STYLE: &str = package!("web/static/app.css");
