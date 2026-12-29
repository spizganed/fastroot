# Security

sidepod is chroot without root, but it is **not a security boundary**. The kernel does not know about the folder: the path work happens inside each program. A system call that sidepod did not patch reaches the real file system.
The programs run as the user of the app, with all its rights: its files, its permissions, its network. The user 0 that they see is a fake and gives no more rights on the phone.
`POD_GUARD` stops accidents, not a program that wants to get out ([docs/GAPS.md](docs/GAPS.md#the-guard)).

Report a security problem in private, with [GitHub private vulnerability reporting](https://github.com/spizganed/mtty/security/advisories/new) of the mtty repo, where sidepod is developed. Do not open a public issue for it.
Give the phone, the Android version, how you run sidepod, and the steps. We answer within 7 days.
