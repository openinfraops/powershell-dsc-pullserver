# Release v2.0.1

Date: not released yet

Fixes for 2.0.0. This note is completed as the changes are merged in the branch `v2.0.1`.

## API changes

**No API changes** so far.

## Changes

- **A click on "Run" is no longer lost.** The Scheduler page draws its table again every
  second. A click was ignored when the button was replaced between the press and the release
  of the mouse. The table is now drawn only when something changed, and never during a click.

## Impacted files

- `doc/releases/release_v2.0.1.md`
- `doc/README.md`
- `internal/assets/web/scheduler_config.js`
