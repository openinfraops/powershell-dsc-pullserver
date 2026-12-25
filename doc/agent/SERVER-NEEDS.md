# dsc-agent — server needs

The `v2.1-agent` branch must work against an **unmodified v2.0.0 server** using
only the existing MS-DSCPM endpoints. **Server packages must not be modified.**

If, while building the agent, a change to a server package seems necessary, do
**not** make it. Record it here instead (what is needed, why, and which work
package hit it), then continue with a workaround behind an interface. The
maintainer decides whether to accept a server change on a later branch.

| ID | Need | Why | Workaround used | Work package |
|---|---|---|---|---|
