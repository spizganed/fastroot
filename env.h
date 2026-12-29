// sidepod: the names of its environment variables. Licence: Apache-2.0.
// POD_<name>. Until 0.2 the engine had the name fastroot, and its variables were FR_<name>. An old name still counts when the new one is not
// set: a program of the old engine that starts one with this engine (an update in Termux while a system runs), scripts of users, other apps.
// The hook sets only the new names. Programs get no FR_ variable from it.
#ifndef POD_ENV_H
#define POD_ENV_H
/* The name behind the prefix ("ROOT=..."), or 0. old: the prefix FR_. */
static inline const char *pod_var(const char *s, int old) {
  if (old) return s[0] == 'F' && s[1] == 'R' && s[2] == '_' ? s + 3 : 0;
  return s[0] == 'P' && s[1] == 'O' && s[2] == 'D' && s[3] == '_' ? s + 4 : 0;
}
#endif
