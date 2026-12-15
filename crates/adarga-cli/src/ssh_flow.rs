// SPDX-License-Identifier: Apache-2.0
//! dialoguer-backed prompts for the `ssh_access` pre-flight flow.
//!
//! The flow logic lives in `adarga_core::ssh_access` behind
//! `SshAccessPrompter`; this module only adapts it to the terminal.

use adarga_core::ssh_access::SshAccessPrompter;

/// Interactive terminal implementation of the pre-flight UI seam.
pub struct DialoguerPrompter;

fn is_interrupted(error: &dialoguer::Error) -> bool {
    matches!(error, dialoguer::Error::IO(io) if io.kind() == std::io::ErrorKind::Interrupted)
}

impl SshAccessPrompter for DialoguerPrompter {
    fn show(&mut self, text: &str) {
        println!("{text}");
    }

    fn choose(&mut self, prompt: &str, options: &[String]) -> Result<Option<usize>, String> {
        match dialoguer::Select::new()
            .with_prompt(prompt)
            .items(options)
            .default(0)
            .interact_opt()
        {
            Ok(selection) => Ok(selection),
            Err(error) if is_interrupted(&error) => Ok(None),
            Err(error) => Err(format!("interactive selection failed: {error}")),
        }
    }

    fn input(&mut self, prompt: &str) -> Result<Option<String>, String> {
        match dialoguer::Input::<String>::new()
            .with_prompt(prompt)
            .allow_empty(true)
            .interact_text()
        {
            Ok(value) => Ok(Some(value)),
            Err(error) if is_interrupted(&error) => Ok(None),
            Err(error) => Err(format!("interactive input failed: {error}")),
        }
    }

    fn confirm(&mut self, prompt: &str) -> Result<Option<bool>, String> {
        match dialoguer::Confirm::new()
            .with_prompt(prompt)
            .default(false)
            .interact_opt()
        {
            Ok(answer) => Ok(answer),
            Err(error) if is_interrupted(&error) => Ok(None),
            Err(error) => Err(format!("interactive confirmation failed: {error}")),
        }
    }
}
