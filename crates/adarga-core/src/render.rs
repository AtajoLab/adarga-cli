// SPDX-License-Identifier: Apache-2.0
//! Template rendering for rule file contents and action arguments.
//!
//! Templates are evaluated with [minijinja] over the resolved parameter
//! table. Undefined variables are errors (`UndefinedBehavior::Strict`) so a
//! typo in a rule fails loudly instead of silently rendering an empty
//! string.
//!
//! [minijinja]: https://github.com/mitsuhiko/minijinja

use minijinja::{Environment, UndefinedBehavior, Value};

#[derive(Debug, thiserror::Error)]
pub enum RenderError {
    #[error("template error: {0}")]
    Template(#[from] minijinja::Error),
}

/// Render `template` against the parameter `context`.
///
/// MiniJinja strips one trailing newline from templates (like Jinja2);
/// config files need their final newline, so it is restored when the
/// template itself ended with one.
pub fn render(template: &str, context: &toml::Table) -> Result<String, RenderError> {
    let mut env = Environment::new();
    env.set_undefined_behavior(UndefinedBehavior::Strict);
    let compiled = env.template_from_str(template)?;
    let value = Value::from_serialize(context);
    let mut rendered = compiled.render(value)?;
    if template.ends_with('\n') && !rendered.ends_with('\n') {
        rendered.push('\n');
    }
    Ok(rendered)
}

/// Render a truthiness expression used by `when` guards on actions.
/// Accepts the literal rendered booleans `true`/`True` and `false`/`False`;
/// anything else is an error.
pub fn render_when(expression: &str, context: &toml::Table) -> Result<bool, RenderError> {
    let rendered = render(expression, context)?;
    match rendered.trim() {
        "true" | "True" => Ok(true),
        "false" | "False" => Ok(false),
        other => Err(RenderError::Template(minijinja::Error::new(
            minijinja::ErrorKind::InvalidOperation,
            format!("`when` expression `{expression}` must render to true/false, got `{other}`"),
        ))),
    }
}

/// Render one argv element; used by command actions. The element may
/// reference any parameter.
pub fn render_argv_element(element: &str, context: &toml::Table) -> Result<String, RenderError> {
    render(element, context)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context(source: &str) -> toml::Table {
        toml::from_str(source).unwrap()
    }

    #[test]
    fn renders_lists_and_conditionals() {
        let ctx = context(
            "[firewall]\nallowed_ports = [22, 80, 443]\ntrusted_interface = \"\"\n[ssh]\nallow_users = [\"ops\"]\n",
        );
        let out = render(
            "{% for port in firewall.allowed_ports %}port {{ port }}\n{% endfor %}",
            &ctx,
        )
        .unwrap();
        assert_eq!(out, "port 22\nport 80\nport 443\n");

        let out = render(
            "{% if ssh.allow_users %}AllowUsers {{ ssh.allow_users | join(' ') }}\n{% endif %}",
            &ctx,
        )
        .unwrap();
        assert_eq!(out, "AllowUsers ops\n");

        let out = render(
            "{% if firewall.trusted_interface %}iface {{ firewall.trusted_interface }}{% else %}no iface{% endif %}",
            &ctx,
        )
        .unwrap();
        assert_eq!(out, "no iface");
    }

    #[test]
    fn undefined_variables_are_errors() {
        let ctx = context("[a]\nb = 1\n");
        let err = render("{{ missing }}", &ctx).unwrap_err();
        assert!(err.to_string().contains("template error"), "{err}");
    }

    #[test]
    fn when_expressions_evaluate_to_bool() {
        let ctx = context("[firewall]\ntrusted_interface = \"docker0\"\n");
        assert!(render_when("{{ firewall.trusted_interface != '' }}", &ctx).unwrap());
        let empty = context("[firewall]\ntrusted_interface = \"\"\n");
        assert!(!render_when("{{ firewall.trusted_interface != '' }}", &empty).unwrap());
        // Non-boolean rendering is rejected.
        assert!(render_when("{{ firewall.trusted_interface }}", &ctx).is_err());
    }

    #[test]
    fn argv_elements_render_scalars() {
        let ctx = context("[firewall]\nport = 443\n");
        assert_eq!(
            render_argv_element("{{ firewall.port }}/tcp", &ctx).unwrap(),
            "443/tcp"
        );
        // Plain strings pass through untouched.
        assert_eq!(render_argv_element("ufw", &ctx).unwrap(), "ufw");
    }
}
