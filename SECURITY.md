# Security

Please report a fault in private: open the [Security tab](https://github.com/safzanpirani/winhand/security) of this repository and choose "Report a vulnerability". Do not open a public issue for it.

Say which version you used and what somebody could do with the fault. Steps that show it help most.

These count as faults:

- a program without administrator rights that gets an answer from an installed daemon or reads its key,
- a request that is accepted without the key, or a message that is changed, reordered or repeated on the way,
- a way to replace the exe or the scheduled task without administrator rights,
- a step that reaches another window than the one named in the request.

Administrators of the PC can send requests to winhand. That is how it is meant, and the README says so.

Fixes go into the newest version only.
