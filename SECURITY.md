# Security & Responsible Disclosure

## Intent

This repository documents two attack classes against QNX resource managers under `secpol` enforcement, **for defensive purposes only**.

The published code is intentionally minimal. It demonstrates the *mechanism*, not a weaponized exploit. It is intended for:

- Internal red-team exercises against your own QNX integration pipelines
- TARA workshop training material
- CI/CD gate development (test the gate against the attack)
- Academic and industry conference content

## What This Repository Is **Not**

❌ Not a 0-day in QNX, BlackBerry, or any specific vendor's product
❌ Not an exploit kit
❌ Not a vulnerability against any deployed automotive ECU
❌ Not a defect in the `secpol` framework itself

The framework operates exactly as designed. The attacks exploit a structural property of mandatory access control lifecycles that has been understood in academic literature for years (Iago attacks, TOCTOU against capability transitions). This repository connects that academic understanding to a concrete automotive supply-chain context.

## Reporting Issues

Found an error in the writeup, mitigation guidance, or reference code?

- Open a GitHub issue, **or**
- Contact the author via the LinkedIn profile linked in the main `README.md`

For coordinated disclosure of attacks on production systems built on this material, please reach out privately first.

## Scope of Responsibility

The author publishes this material in good faith for the benefit of the automotive cybersecurity community. The author:

- Does **not** authorize use of this material against systems the user does not own
- Does **not** authorize deployment of modified versions to production vehicles
- Does **not** authorize use of this material to undermine functional safety or cybersecurity certification of any product

Use of this material implies acceptance of these constraints.

## Acknowledgements

The attack patterns described here are not novel as primitives — they are well-known in OS security research. The contribution of this work is the **applied analysis** in an automotive supply-chain + ISO 21434 context, and the **operational mitigation guidance** for OEM and Tier-1 programs.

Prior art that informed this work is cited in the main `README.md`.
