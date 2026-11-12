# Security

fastroot is not a sandbox. It changes paths so that programs see a folder as `/`. It does not stop a program from leaving that folder: a raw system call that the shim does not patch, or a program that loads its own code, reaches the real file system with the rights of the app.

Report a security problem by a private message: use "Report a vulnerability" on the Security tab of the GitHub repo. Do not open a public issue for it.
Give the phone, the Android version, how you run fastroot, and the steps. We answer within 7 days.
