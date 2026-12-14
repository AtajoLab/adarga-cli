#!/usr/bin/env bash
# PTY regression test for the adarga panel.
#
# Drives the real binary inside a tmux pseudoterminal at 80x24 and 120x36
# with real keyboard events:
#   Home (before audit) -> Enter (read-only audit, no confirmation)
#   -> Results (auto-opened) with detail pane at 120x36
#   -> Down + Tab/Tab (filter toggle and cursor kept) -> Enter Details
#   -> p Preview -> Esc (back to the same Details) -> a (confirm, real ID
#      and title) -> Esc (cancel; no run journal) -> Esc/Esc (Results -> Home
#      keeping selection and filter) -> ? Help -> q quit.
#
# The panel runs against an isolated --state-root and the flow never
# confirms an apply, so it never changes the host.
#
# Usage: tests/pty_smoke.sh [adarga-binary]
set -euo pipefail

BIN="${1:-./target/debug/adarga}"
BIN="$(realpath "$BIN")"
OUT="$(mktemp -d)"
trap 'tmux kill-session -t ad 2>/dev/null || true; rm -rf "$OUT"' EXIT

fail() {
  echo "FAIL: $*" >&2
  tmux capture-pane -t ad -p >&2 2>/dev/null || true
  exit 1
}

capture() { tmux capture-pane -t ad -p; }

wait_for() {
  local pattern="$1" what="$2" tries=0 screen
  while (( tries < 60 )); do
    screen="$(capture)"
    if grep -qE -- "$pattern" <<<"$screen"; then
      return 0
    fi
    sleep 0.2
    tries=$((tries + 1))
  done
  fail "$what (missing pattern: $pattern)"
}

assert_has() {
  local pattern="$1" what="$2" screen
  screen="$(capture)"
  grep -qE -- "$pattern" <<<"$screen" || fail "$what (missing pattern: $pattern)"
}

assert_lacks() {
  local pattern="$1" what="$2" screen
  screen="$(capture)"
  if grep -qE -- "$pattern" <<<"$screen"; then
    fail "$what (unexpected pattern: $pattern)"
  fi
}

# The selected rule id on Results: the footer line reads `<id>  i/N · ...`.
selected_id() {
  local screen
  screen="$(capture)"
  awk '/[0-9]+\/[0-9]+/ { if (match($0, /[a-z0-9_]+\.[a-z0-9_]+/)) { print substr($0, RSTART, RLENGTH); exit } }' <<<"$screen"
}

# Flat screen text with box borders removed and whitespace collapsed, so a
# title wrapped inside the confirmation popup is searchable as one phrase.
flat_text() {
  capture | sed 's/│//g' | tr '\n' ' ' | tr -s ' '
}

run_flow() {
  local w="$1" h="$2"
  local state="$OUT/state-${w}x${h}"
  tmux kill-session -t ad 2>/dev/null || true
  sleep 0.2
  tmux new-session -d -s ad -x "$w" -y "$h" "bash --noprofile --norc"
  tmux send-keys -t ad "PS1='\$ '; clear" Enter
  sleep 0.4
  tmux send-keys -t ad "export PS1='\$ '; cd '$PWD' && '$BIN' --state-root '$state'" Enter

  # Home before any audit: clear primary action, real privileges, no
  # duplicated summary or extra Enter warning.
  wait_for "Check this system" "${w}x${h}: Home screen"
  assert_has "· (Unprivileged|root)" "${w}x${h}: Home privilege line"
  assert_has "Run audit" "${w}x${h}: Home primary action"
  assert_has "Read-only · Checks 16 rules · No changes" "${w}x${h}: Home read-only note"
  assert_has "Move.*Enter Select.*\? Help.*q Quit" "${w}x${h}: Home footer"
  assert_lacks "No failures|0 issues|press Enter" "${w}x${h}: Home has no extra warning"

  # Enter runs the read-only audit without confirmation and lands on Results.
  tmux send-keys -t ad Enter
  wait_for "Home / Audit" "${w}x${h}: Results breadcrumb"
  sleep 0.3

  # Results: summary first, partial coverage or issues, never a false success.
  assert_has "filter: " "${w}x${h}: Results filter line"
  assert_has "(Partial audit · [0-9]+ of 16 checked|No rules checked|[0-9]+ issues? to review|All 16 rules pass)" \
    "${w}x${h}: Results headline"
  assert_lacks "No failures|0 issues" "${w}x${h}: Results never reads as a false success"
  assert_lacks "\{\{|rule\(s\)|audit complete" "${w}x${h}: Results clean presentation"
  assert_lacks "audited" "${w}x${h}: Results footer names only ID and position"
  assert_has "Enter Details" "${w}x${h}: Results footer action"

  local filter_before results_screen
  results_screen="$(capture)"
  filter_before="$(grep -oE 'filter: (Issues|All)' <<<"$results_screen" | head -1)"
  if grep -qE '[0-9]+ issues? to review' <<<"$results_screen"; then
    [ "$filter_before" = "filter: Issues" ] || fail "${w}x${h}: issues must open the Issues filter"
  else
    [ "$filter_before" = "filter: All" ] || fail "${w}x${h}: clean/partial audit must open the All filter"
  fi

  # 120x36 splits list and detail with one vertical separator, no
  # concatenated titles; 80x24 keeps the full list and opens details on Enter.
  if (( w >= 110 )); then
    assert_has " │ " "${w}x${h}: wide results vertical separator"
    assert_has "severity high" "${w}x${h}: wide results detail pane"
    assert_has "(FAIL|SKIP|PASS|ERROR|FIXED|PLANNED) — " "${w}x${h}: wide results detail status"
  else
    assert_lacks " │ " "${w}x${h}: narrow results has no detail pane"
  fi

  # Move one row down, toggle the filter twice, then pick the moved row
  # again so the rest of the flow runs on a non-first selection.
  local id0 id1
  id0="$(selected_id)"
  [ -n "$id0" ] || fail "${w}x${h}: no selected id on Results"
  tmux send-keys -t ad Down
  sleep 0.3
  [ "$(selected_id)" != "$id0" ] || fail "${w}x${h}: Down did not move the selection"
  tmux send-keys -t ad Tab
  sleep 0.3
  if [ "$filter_before" = "filter: Issues" ]; then
    assert_has "filter: All" "${w}x${h}: Tab switched Issues -> All"
  else
    assert_has "filter: Issues" "${w}x${h}: Tab switched All -> Issues"
    if ! grep -qE '[0-9]+ issues? to review' <<<"$results_screen"; then
      # Empty Issues filter on a partial audit: explicit wording, real
      # cause, one action, and no inactive move/detail keys.
      if grep -qE 'Partial audit' <<<"$results_screen"; then
        assert_has "No issues found in the rules checked" "${w}x${h}: empty Issues wording"
      else
        assert_has "No rules checked" "${w}x${h}: zero-checked wording"
      fi
      assert_has "skipped: " "${w}x${h}: skip cause"
      assert_has "Press Tab to show all 16 rules\." "${w}x${h}: single action"
      assert_has "Tab Show all" "${w}x${h}: empty footer show all"
      assert_has "Esc Back" "${w}x${h}: empty footer back"
      assert_has "\? Help" "${w}x${h}: empty footer help"
      assert_lacks "rule\(s\)|Move|Enter Details|audit complete" "${w}x${h}: empty state clean"
    fi
  fi
  tmux send-keys -t ad Tab
  sleep 0.3
  assert_has "$filter_before" "${w}x${h}: Tab restored the original filter"
  tmux send-keys -t ad Down
  sleep 0.3
  id1="$(selected_id)"
  [ -n "$id1" ] || fail "${w}x${h}: no selected id after moving down"
  [ "$id1" != "$id0" ] || fail "${w}x${h}: selection did not move"

  # Enter opens Details for the selected rule.
  tmux send-keys -t ad Enter
  wait_for "Home / Audit / $id1" "${w}x${h}: Details breadcrumb"
  assert_has "Finding" "${w}x${h}: Details Finding section"
  assert_has "Planned change" "${w}x${h}: Details Planned change section"
  assert_has "p Preview" "${w}x${h}: Details preview key"
  assert_lacks "\{\{|rule\(s\)|audit complete" "${w}x${h}: Details clean presentation"
  assert_has "Manual rollback required" "${w}x${h}: manual rollback warning"

  local title
  title="$(capture | sed -n '2p' | sed 's/^  //; s/ *$//')"
  [ -n "$title" ] || fail "${w}x${h}: Details title missing"

  if (( w <= 80 )); then
    # At 80x24 the firewall detail overflows: the scroll hint must appear
    # and scrolling must reveal the rest (References) without truncation.
    assert_has "↓" "${w}x${h}: Details scroll indicator"
    tmux send-keys -t ad Down Down Down Down Down Down Down Down Down Down
    sleep 0.3
    assert_has "References" "${w}x${h}: Details References after scroll"
    tmux send-keys -t ad Up Up Up Up Up Up Up Up Up Up Up Up Up Up Up Up
    sleep 0.3
  else
    assert_has "References" "${w}x${h}: Details References section"
  fi

  # Preview: scope and risks, then Esc returns to the same Details.
  tmux send-keys -t ad p
  wait_for "Preview — $id1" "${w}x${h}: Preview title"
  assert_has "Scope" "${w}x${h}: Preview Scope section"
  assert_has "Risks" "${w}x${h}: Preview Risks section"
  assert_has "Manual rollback required" "${w}x${h}: Preview rollback warning"
  assert_lacks "\{\{|allow in on|rule\(s\)|audit complete" "${w}x${h}: Preview clean presentation"
  if (( w <= 80 )); then
    assert_has "↓" "${w}x${h}: Preview scroll indicator"
  else
    assert_has "not a simulation" "${w}x${h}: Preview honesty note"
  fi
  tmux send-keys -t ad Escape
  wait_for "Home / Audit / $id1" "${w}x${h}: Esc returns to the same Details"

  # Confirmation: explicit, real ID and title, defaults to cancel; Esc
  # cancels before anything starts and writes no run journal.
  tmux send-keys -t ad a
  wait_for "Confirm apply" "${w}x${h}: apply confirmation"
  assert_has "Apply 1 rule\?" "${w}x${h}: singular confirmation wording"
  assert_has "No \(n · esc\)" "${w}x${h}: cancel option visible"
  assert_has "Manual rollback required" "${w}x${h}: confirmation warns manual rollback from metadata"
  assert_lacks "rollback is available|Run history" "${w}x${h}: no generic rollback promise"
  # Warning and cancel control must be visible inside the popup, not clipped
  # by a fixed-height box at 80x24.
  assert_has "Manual rollback required" "${w}x${h}: visible manual rollback warning"
  local flat
  flat="$(flat_text)"
  grep -qF -- "$id1 — $title" <<<"$flat" \
    || fail "${w}x${h}: confirmation must show the real ID and title ($id1 — $title)"
  tmux send-keys -t ad Escape
  sleep 0.4
  assert_lacks "Confirm apply" "${w}x${h}: Esc cancels the confirmation"
  assert_has "Home / Audit / $id1" "${w}x${h}: cancel returns to Details"
  if [ -d "$state/runs" ] && [ -n "$(ls -A "$state/runs" 2>/dev/null)" ]; then
    fail "${w}x${h}: cancelled apply created a run journal"
  fi

  # Back twice: Details -> Results (same selection and filter) -> Home.
  tmux send-keys -t ad Escape
  wait_for "Home / Audit" "${w}x${h}: back to Results"
  [ "$(selected_id)" = "$id1" ] || fail "${w}x${h}: selection lost returning to Results"
  assert_has "$filter_before" "${w}x${h}: filter lost returning to Results"
  tmux send-keys -t ad Escape
  wait_for "Check this system" "${w}x${h}: back to Home"
  assert_has "View results" "${w}x${h}: Home offers View results after audit"
  assert_has "Run audit again" "${w}x${h}: Home offers Run audit again after audit"
  assert_has "(Partial audit · [0-9]+ of 16 checked|No rules checked|[0-9]+ issues? to review)" \
    "${w}x${h}: Home result summary"
  assert_lacks "No failures|0 issues|audit complete" "${w}x${h}: Home never reads as a false success"

  # Help overlay opens and closes.
  tmux send-keys -t ad "?"
  wait_for "adarga panel — keys" "${w}x${h}: help overlay"
  tmux send-keys -t ad x
  sleep 0.3
  assert_lacks "adarga panel — keys" "${w}x${h}: any key closes help"

  # q quits from Home, restores the terminal (shell prompt back), and no
  # run journal was ever created.
  tmux send-keys -t ad q
  local tries=0 screen
  while (( tries < 30 )); do
    screen="$(capture)"
    if ! grep -qF "Check this system" <<<"$screen"; then
      break
    fi
    sleep 0.2
    tries=$((tries + 1))
  done
  screen="$(capture)"
  if grep -qF "Check this system" <<<"$screen"; then
    fail "${w}x${h}: q did not quit the panel"
  fi
  if [ -d "$state/runs" ] && [ -n "$(ls -A "$state/runs" 2>/dev/null)" ]; then
    fail "${w}x${h}: panel created a run journal without a confirmed apply"
  fi
  tmux kill-session -t ad 2>/dev/null || true
  echo "ok ${w}x${h}"
}

run_flow 80 24
run_flow 120 36
echo "PTY smoke test passed"
