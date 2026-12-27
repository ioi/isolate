/*
 *	Process Isolator -- Rules
 *
 *	(c) 2012-2026 Martin Mares <mj@ucw.cz>
 *	(c) 2012-2014 Bernard Blackham <bernard@blackham.com.au>
 */

#include "isolate.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <mntent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/capability.h>
#include <sys/mount.h>
#include <sys/quota.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <unistd.h>

/*** Environment rules ***/

struct env_rule {
  char *var;			// Variable to match
  char *val;			// ""=clear, NULL=inherit
  int var_len;
  struct env_rule *next;
};

static struct env_rule *first_env_rule;
static struct env_rule **last_env_rule = &first_env_rule;

static struct env_rule default_env_rules[] = {
  { .var = "LIBC_FATAL_STDERR_", .val = "1", .var_len = 18 },
};

int
set_env_action(char *a0)
{
  struct env_rule *r = xmalloc(sizeof(*r) + strlen(a0) + 1);
  char *a = (char *)(r+1);
  strcpy(a, a0);

  char *sep = strchr(a, '=');
  if (sep == a)
    return 0;
  r->var = a;
  if (sep)
    {
      *sep++ = 0;
      r->val = sep;
    }
  else
    r->val = NULL;
  *last_env_rule = r;
  last_env_rule = &r->next;
  r->next = NULL;
  return 1;
}

static int
match_env_var(char *env_entry, struct env_rule *r)
{
  if (strncmp(env_entry, r->var, r->var_len))
    return 0;
  return (env_entry[r->var_len] == '=');
}

static void
apply_env_rule(char **env, int *env_sizep, struct env_rule *r)
{
  // First remove the variable if already set
  int pos = 0;
  while (pos < *env_sizep && !match_env_var(env[pos], r))
    pos++;
  if (pos < *env_sizep)
    {
      (*env_sizep)--;
      env[pos] = env[*env_sizep];
      env[*env_sizep] = NULL;
    }

  // What is the new value?
  char *new;
  if (r->val)
    {
      if (!r->val[0])
	return;
      new = xsprintf("%s=%s", r->var, r->val);
    }
  else
    {
      pos = 0;
      while (environ[pos] && !match_env_var(environ[pos], r))
	pos++;
      if (!(new = environ[pos]))
	return;
    }

  // Add it at the end of the array
  env[(*env_sizep)++] = new;
  env[*env_sizep] = NULL;
}

char **
setup_environment(void)
{
  // Link built-in rules with user rules
  for (int i=ARRAY_SIZE(default_env_rules)-1; i >= 0; i--)
    {
      default_env_rules[i].next = first_env_rule;
      first_env_rule = &default_env_rules[i];
    }

  // Scan the original environment
  char **orig_env = environ;
  int orig_size = 0;
  while (orig_env[orig_size])
    orig_size++;

  // For each rule, reserve one more slot and calculate length
  int num_rules = 0;
  for (struct env_rule *r = first_env_rule; r; r=r->next)
    {
      num_rules++;
      r->var_len = strlen(r->var);
    }

  // Create a new environment
  char **env = xmalloc((orig_size + num_rules + 1) * sizeof(char *));
  int size;
  if (pass_environ)
    {
      memcpy(env, environ, orig_size * sizeof(char *));
      size = orig_size;
    }
  else
    size = 0;
  env[size] = NULL;

  // Apply the rules one by one
  for (struct env_rule *r = first_env_rule; r; r=r->next)
    apply_env_rule(env, &size, r);

  // Return the new env and pass some gossip
  if (verbose > 1)
    {
      fprintf(stderr, "Passing environment:\n");
      for (int i=0; env[i]; i++)
	fprintf(stderr, "\t%s\n", env[i]);
    }
  return env;
}

/*** Directory rules: Parsing ***/

enum dir_rule_type {
  DIR_RULE_UNKNOWN,
  DIR_RULE_BIND,
  DIR_RULE_FS,
  DIR_RULE_TMP,
  DIR_RULE_SYMLINK,
  DIR_RULE_MKDIR,
};

enum dir_rule_flags {
  DIR_FLAG_RW = 1,
  DIR_FLAG_NOEXEC = 2,
  DIR_FLAG_MAYBE = 4,
  DIR_FLAG_DEV = 8,
  DIR_FLAG_NOREC = 16,
  DIR_FLAG_AUTOLINK = 32,
  DIR_FLAG_ROOT = 64,		// Relative to host's root (used in built-in rules only)
  // The following flags are used internally
  DIR_FLAG_DEFAULT = 1U << 16,
  DIR_FLAG_DISABLED = 1U << 17,
  DIR_FLAG_MOUNT_POINT = 1U << 18,
  DIR_FLAG_MOUNT_LEAF = 1U << 19,	// file or symlink
  DIR_FLAG_NO_OVERRIDE = 1U << 20,	// A new rule with this flag does not override an existing one
};

struct dir_rule {
  char *inside;			// A relative path
  char *outside;		// This can be an absolute path or a relative path starting with "./"
  enum dir_rule_type type;
  unsigned int flags;		// DIR_FLAG_xxx
  struct dir_rule *next;
};

static const char * const dir_type_names[] = { ":", "bind", "fs", "tmp", "symlink", "mkdir" };
static const char * const dir_flag_names[] = { "rw", "noexec", "maybe", "dev", "norec", "autolink", "root" };
static const char * const dir_internal_flag_names[] = { "default", "disabled", "mount-point", "mount-leaf", "no-override" };

static struct dir_rule *first_dir_rule;
static struct dir_rule **last_dir_rule = &first_dir_rule;

static char *
sanitize_dir_path(char **ppath)
{
  char *old = *ppath;
  char *new = xmalloc(strlen(old) + 1);
  *ppath = new;

  char *o = old;
  char *n = new;

  // Strip leading slashes
  while (*o == '/')
    o++;
  if (!*o)
    return "Mouting over the root is not allowed";

  // Scan components, remove ""/"." and reject ".."
  while (*o)
    {
      char *next = strchr(o, '/');
      if (!next)
	next = o + strlen(o);

      size_t len = next - o;
      if (len == 0)
	;
      else if (len == 1 && !memcmp(o, ".", 1))
	;
      else if (len == 2 && !memcmp(o, "..", 2))
	return "'..' in paths is not allowed";
      else
	{
	  if (n != new)
	    *n++ = '/';
	  memcpy(n, o, len);
	  n += len;
	}

      o = *next ? next+1 : next;
    }

  *n = 0;
  return NULL;
}

static const char *
add_dir_rule(char *in, char *out, enum dir_rule_type type, unsigned int flags)
{
  // Make sure that "in" does not try to escape the box
  const char *err = sanitize_dir_path(&in);
  if (err)
    return err;

  // Override an existing rule
  struct dir_rule *r;
  for (r = first_dir_rule; r; r = r->next)
    if (!strcmp(r->inside, in))
      {
	if ((flags & DIR_FLAG_NO_OVERRIDE) && !(r->flags & DIR_FLAG_DISABLED))
	  return NULL;
	break;
      }

  // Add a new rule
  if (!r)
    {
      r = xmalloc(sizeof(*r));
      r->inside = in;
      *last_dir_rule = r;
      last_dir_rule = &r->next;
      r->next = NULL;
    }
  r->outside = out;
  r->type = type;
  r->flags = flags & ~DIR_FLAG_NO_OVERRIDE;
  return NULL;
}

static bool
parse_dir_option(char *given, const char * const opt_names[], unsigned int num_options, unsigned int *dest)
{
  for (unsigned int i = 0; i < num_options; i++)
    if (!strcmp(given, opt_names[i]))
      {
	*dest = i;
	return true;
      }
  return false;
}

static bool
valid_filesystem_p(const char *fs)
{
  return (!strcmp(fs, "proc") ||
          !strcmp(fs, "sysfs") ||
          !strcmp(fs, "tmpfs") ||
          !strcmp(fs, "devpts"));
}

static const char *
set_dir_action_ext(const char *arg, unsigned int ext_flags)
{
  char *copy = xstrdup(arg);

  char *colon = strchr(copy, ':');
  enum dir_rule_type type = DIR_RULE_UNKNOWN;
  unsigned int flags = ext_flags;
  while (colon)
    {
      *colon = 0;
      char *opt = colon + 1;
      char *next = strchr(opt, ':');
      if (next)
	*next = 0;
      unsigned int flag;
      if (parse_dir_option(opt, dir_type_names, ARRAY_SIZE(dir_type_names), &flag))
	{
	  if (type != DIR_RULE_UNKNOWN)
	    die("A single rule can have at most one type");
	  type = flag;
	}
      else if (parse_dir_option(opt, dir_flag_names, ARRAY_SIZE(dir_flag_names), &flag))
	flags |= (1U << flag);
      else
	// We leak memory, but we are going to die anyway
	return xsprintf("Unknown option '%s'", opt);
      colon = next;
    }

  char *eq = strchr(copy, '=');
  if (eq)
    *eq++ = 0;

  switch (type)
    {
    case DIR_RULE_UNKNOWN:
    case DIR_RULE_BIND:
      if (eq)
	{
	  if (!eq[0])
	    return add_dir_rule(copy, NULL, DIR_RULE_BIND, DIR_FLAG_DISABLED);
	  if (eq[0] != '/' && strncmp(eq, "./", 2))
	    return "Right-hand side must start with '/' or './'";
	  return add_dir_rule(copy, eq, DIR_RULE_BIND, flags);
	}
      else
	return add_dir_rule(copy, join_paths("/", copy), DIR_RULE_BIND, flags);
    case DIR_RULE_FS:
      if (!eq)
	return "Missing filesystem name";
      if (!valid_filesystem_p(eq))
	return "This filesystem is not supported";
      return add_dir_rule(copy, eq, type, flags);
    case DIR_RULE_TMP:
      if (eq)
	return "Temporary directory mounts do not have a right-hand side";
      /*
       *  Construct an outside temporary directory, which will be later
       *  chowned to box_uid. The hierarchy of these directories is intentionally
       *  flat, so that we avoid writing to a directory which might have already
       *  tampered with in a previous run of the sandbox.
       */
      char *out = xsprintf("./tmp/%s", copy);
      for (char *p = out + strlen("./tmp/"); *p; p++)
	if (*p == '/')
	  *p = ':';		// This is safe, there were no colons in "out"
      return add_dir_rule(copy, out, type, flags | DIR_FLAG_RW);
    case DIR_RULE_SYMLINK:
      if (eq)
	return add_dir_rule(copy, eq, type, flags);
      else
	die("Symlink rules must have a right-hand side");
    case DIR_RULE_MKDIR:
      if (eq)
	die("Make directory rules must not have a right-hand side");
      else
	return add_dir_rule(copy, copy, type, flags);
    default:
      die("Internal error: Unknown rule type");
    }
}

const char *
set_dir_action(const char *arg)
{
  return set_dir_action_ext(arg, 0);
}

static void
set_dir_action_default(const char *arg)
{
  const char *err = set_dir_action_ext(arg, DIR_FLAG_DEFAULT);
  if (err)
    die("Error parsing built-in directory rule '%s': %s", arg, err);
}

void
init_dir_rules(void)
{
  set_dir_action_default("box=./box:rw");
  set_dir_action_default("bin:autolink:root");
  set_dir_action_default("dev:dev:norec");
  set_dir_action_default("dev/shm=tmpfs:fs:rw");
  set_dir_action_default("lib:autolink:root");
  set_dir_action_default("lib64:maybe:autolink:root");
  set_dir_action_default("proc=proc:fs");
  set_dir_action_default("run:tmp");
  set_dir_action_default("tmp:tmp");
  set_dir_action_default("usr:root");
}

void
disable_default_dir_rules(void)
{
  for (struct dir_rule *r = first_dir_rule; r; r=r->next)
    if (r->flags & DIR_FLAG_DEFAULT)
      r->flags |= DIR_FLAG_DISABLED;
}

void
set_dir_rules_for_root(const char *root)
{
  // Disable existing root rules
  for (struct dir_rule *r = first_dir_rule; r; r=r->next)
    if (r->flags & DIR_FLAG_ROOT)
      r->flags |= DIR_FLAG_DISABLED;

  if (root[0] != '/')
    die("--root must be an absolute path");

  switch_fsid_to_caller();
    {
      DIR *dir = opendir(root);
      if (!dir)
	die("Cannot scan directory %s: %m", root);

      struct dirent *de;
      while (de = readdir(dir))
	{
	  if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
	    continue;

	  char *path = join_paths(root, de->d_name);
	  struct stat st;
	  if (lstat(path, &st) < 0)
	    die("Cannot stat %s: %m", path);

	  if (S_ISDIR(st.st_mode) || S_ISREG(st.st_mode) || S_ISLNK(st.st_mode))
	    add_dir_rule(xstrdup(de->d_name), xstrdup(path), DIR_RULE_BIND, DIR_FLAG_ROOT | DIR_FLAG_AUTOLINK | DIR_FLAG_NO_OVERRIDE);
	  else
	    msg("Root: Ignoring %s which is not a file/directory/symlink\n", root);
	}
      closedir(dir);
    }
  switch_fsid_back();
}

static void
dump_dir_rules(void)
{
  printf("=== Directory rules ===\n");

  for (struct dir_rule *r = first_dir_rule; r; r=r->next)
    {
      if ((r->flags & DIR_FLAG_DISABLED) && verbose < 3)
	continue;

      printf("%-7s %-20s %-20s", dir_type_names[r->type], r->inside, r->outside);

      for (unsigned int i=0; i < ARRAY_SIZE(dir_flag_names); i++)
	if (r->flags & (1U << i))
	  printf(" %s", dir_flag_names[i]);

      if (verbose >= 3)
	for (unsigned int i=0; i < ARRAY_SIZE(dir_internal_flag_names); i++)
	  if (r->flags & (1U << (16 + i)))
	    printf(" %s", dir_internal_flag_names[i]);

      printf("\n");
    }

  printf("=== END ===\n");
}

/*** Directory Rules: Application ***/

static void
set_cap_sys_admin(void)
{
  cap_t caps;
  if (!(caps = cap_get_proc()))
    die("Cannot get capabilities: %m");

  cap_value_t cap_list[] = { CAP_SYS_ADMIN };
  if (cap_set_flag(caps, CAP_EFFECTIVE, 1, cap_list, CAP_SET) < 0)
    die("Cannot modify capabilities");

  if (cap_set_proc(caps) < 0)
    die("Cannot set capabilities: %m");

  cap_free(caps);
}

static void
prepare_dir_rule(struct dir_rule *r)
{
  if (r->flags & DIR_FLAG_DISABLED)
      return;

  char *in = r->inside;
  char *out = r->outside;

  switch (r->type)
    {
    case DIR_RULE_BIND:
      // Check that the source directory exists and possibly modify/skip the rule
      switch_fsid_to_caller();
      struct stat st;
      int stat_ok = (r->flags & DIR_FLAG_AUTOLINK) ? lstat(out, &st) : stat(out, &st);
      switch_fsid_back();

      if (stat_ok < 0)
	{
	  if (errno == ENOENT && (r->flags & DIR_FLAG_MAYBE))
	    {
	      msg("Dir: Not binding %s on %s (does not exist)\n", out, in);
	      r->flags |= DIR_FLAG_DISABLED;
	      return;
	    }
	  else
	    die("Cannot mount %s on %s: %m", out, in);
	}
      else if (S_ISDIR(st.st_mode))
	r->flags |= DIR_FLAG_MOUNT_POINT;
      else if (S_ISREG(st.st_mode))
	r->flags |= DIR_FLAG_MOUNT_LEAF;
      else if (S_ISLNK(st.st_mode))
	{
	  // We are trying to bind-mount a symlink in autolink mode,
	  // so convert the rule to a symlink rule.
	  r->type = DIR_RULE_SYMLINK;
	  r->flags |= DIR_FLAG_MOUNT_LEAF;
	  char dest[1024];
	  int len = readlink(out, dest, sizeof(dest));
	  if (len < 0)
	    die("Cannot read symlink %s: %m", out);
	  else if (len >= (int) sizeof(dest) - 1)
	    die("Cannot read symlink %s: Destination too long", out);
	  dest[len] = 0;
	  r->outside = xstrdup(dest);
	}
      else
	die("Cannot mount %s on %s: Unknown file type", out, in);
      break;
    case DIR_RULE_FS:
    case DIR_RULE_TMP:
      r->flags |= DIR_FLAG_MOUNT_POINT;
      break;
    case DIR_RULE_SYMLINK:
      r->flags |= DIR_FLAG_MOUNT_LEAF;
      break;
    case DIR_RULE_MKDIR:
      break;
    default:
      die("Internal error: Unknown rule type");
    }
}

// We maintain the hierarchy of rule destinations, so that we can detect nested mounts
struct tree_node {
    struct tree_node *next_sibling, *first_child;
    char *name;
    struct dir_rule *rule;
};

static struct tree_node tree_root;

static struct tree_node *
tree_lookup(const char *path, struct tree_node **nearest_with_mount)
{
  *nearest_with_mount = NULL;

  struct tree_node *n = &tree_root;
  const char *p = path;
  while (*p)
    {
      if (n->rule)
	{
	  if (n->rule->flags & DIR_FLAG_MOUNT_POINT)
	    *nearest_with_mount = n;
	  if (n->rule->flags & DIR_FLAG_MOUNT_LEAF)
	    die("Cannot apply a rule for %s below a mounted file/symlink %s", path, n->rule->inside);
	}

      // All paths are already sanitized, so there are no ""/"."/".." components
      const char *next = strchr(p, '/');
      if (!next)
	next = p + strlen(p);

      size_t len = next - p;
      struct tree_node *child = n->first_child;
      while (child && !(strlen(child->name) == len && !memcmp(child->name, p, len)))
	child = child->next_sibling;

      if (!child)
	{
	  child = xmalloc(sizeof(*child));
	  child->next_sibling = n->first_child;
	  n->first_child = child;
	  child->first_child = NULL;
	  child->name = xmalloc(len + 1);
	  memcpy(child->name, p, len);
	  child->name[len] = 0;
	  child->rule = NULL;
	}

      n = child;
      p = *next ? next+1 : next;
    }

  return n;
}

static void switch_cred_to_orig(void)
{
  if (setresuid(orig_uid, orig_uid, 0) < 0 ||
    setresgid(orig_gid, orig_gid, 0) < 0)
    die("Cannot switch UID and GID: %m");
}

static void switch_cred_back(void)
{
  if (setresuid(orig_uid, 0, orig_uid) < 0 ||
    setresgid(orig_gid, 0, orig_gid) < 0)
    die("Cannot switch UID and GID: %m");
}

static void
apply_dir_rule(struct dir_rule *r)
{
  if (r->flags & DIR_FLAG_DISABLED)
    return;

  char *in = r->inside;
  char *out = r->outside;
  char *root_in = join_paths("root", in);

  struct tree_node *node, *parent_with_mount;
  node = tree_lookup(in, &parent_with_mount);

  if (node->rule)
    die("This cannot happen: Multiple rules for the same node have not got merged");
  node->rule = r;

  const char *mount_point_msg = "";
  if (r->flags & DIR_FLAG_MOUNT_POINT)
    {
      if (parent_with_mount)
	mount_point_msg = ", not creating nested mount point";
      else
	make_dir(root_in);
    }
  else if ((r->flags & DIR_FLAG_MOUNT_LEAF) && r->type == DIR_RULE_BIND)
    {
      if (parent_with_mount)
	mount_point_msg = ", not creating nested mount point";
      else
	{
	  make_dir_for(root_in);
	  int fd = open(root_in, O_RDWR | O_CREAT, 0666);
	  if (fd < 0)
	    die("Cannot create destination %s for mount %s: %m", in, out);
	  close(fd);
	}
    }

  unsigned long mount_flags = 0;
  if (!(r->flags & DIR_FLAG_RW))
    mount_flags |= MS_RDONLY;
  if (r->flags & DIR_FLAG_NOEXEC)
    mount_flags |= MS_NOEXEC;
  if (!(r->flags & DIR_FLAG_DEV))
    mount_flags |= MS_NODEV;

  switch (r->type)
    {
    case DIR_RULE_TMP:
      make_dir(out);
      if (chown(out, box_uid, box_gid) < 0)
	die("Cannot chown %s: %m", out);
      if (chmod(out, 0700) < 0)
	die("Cannot chmod %s: %m", out);
      /* Fall through */

    case DIR_RULE_BIND:
      mount_flags |= MS_BIND | MS_NOSUID;
      if (!(r->flags & DIR_FLAG_NOREC))
	mount_flags |= MS_REC;
      msg("Dir: Binding %s on %s (mount flags %lx)%s\n", out, in, mount_flags, mount_point_msg);

      /*
       *  This is tricky. We cannot run mount() with root privileges, since
       *  it could be used to bypass access control if the mounted path
       *  contains elements inaccessible to the user running isolate.
       *
       *  We switch effective UID and GID back to the calling user (which clears
       *  all capabilities, but keeps them in the permitted set) and then
       *  enable CAP_SYS_ADMIN. So we have CAP_SYS_ADMIN (needed for mount),
       *  but not CAP_DAC_OVERRIDE (which allows to bypass permission checks).
       */

      switch_cred_to_orig();
      set_cap_sys_admin();

      // Most mount flags need remount to work
      if (mount(out, root_in, "none", mount_flags, "") < 0 ||
	mount(out, root_in, "none", MS_REMOUNT | mount_flags, "") < 0)
	die("Cannot mount %s on %s: %m", out, in);

      switch_cred_back();
      break;

    case DIR_RULE_FS:
      msg("Dir: Mounting %s on %s (mount flags %lx)%s\n", out, in, mount_flags, mount_point_msg);
      if (mount("none", root_in, out, mount_flags, "") < 0)
	die("Cannot mount %s on %s: %m", out, in);
      if (!strcmp(in, "proc"))
	{
	  // If we are mounting procfs, add hidepid=2, so that only the processes
	  // of the same user are visible. This has to be done as a remount.
	  if (mount("none", root_in, out, MS_REMOUNT | mount_flags, "hidepid=2") < 0)
	    die("Cannot re-mount proc with hidepid option: %m");
	}
      break;

    case DIR_RULE_SYMLINK:
      msg("Dir: Symlinking %s -> %s\n", in, out);
      if (parent_with_mount)
	die("Cannot create symlink %s below a mount point %s", in, parent_with_mount->rule->inside);
      make_dir_for(root_in);
      if (symlink(out, root_in) < 0)
	die("Cannot create symlink %s -> %s: %m", in, out);
      break;

    case DIR_RULE_MKDIR:
      msg("Dir: Creating directory %s\n", in);
      if (parent_with_mount)
	die("Cannot create directory %s below a mount point %s", in, parent_with_mount->rule->inside);
      make_dir(root_in);
      break;

    default:
      die("Internal error: Unknown rule type");
    }

  free(root_in);
}

void
apply_dir_rules(void)
{
  if (verbose > 1)
    dump_dir_rules();

  for (struct dir_rule *r = first_dir_rule; r; r=r->next)
    prepare_dir_rule(r);

  for (struct dir_rule *r = first_dir_rule; r; r=r->next)
    apply_dir_rule(r);
}

/*** Disk quotas ***/

static void
quotactl_error(void)
{
  // This errno has an outstandingly unhelpful message of "no such process".
  if (errno == ESRCH)
    die("Cannot set disk quota: quotas have not been enabled for this filesystem");
  die("Cannot set disk quota: %m");
}

static void
_raw_set_quota(int block_quota, int inode_quota)
{
  struct dqblk dq = {
    .dqb_bhardlimit = block_quota,
    .dqb_bsoftlimit = block_quota,
    .dqb_ihardlimit = inode_quota,
    .dqb_isoftlimit = inode_quota,
    .dqb_valid = QIF_LIMITS,
  };
  void *dq_ptr = (void*)&dq;
  int quota_op = QCMD(Q_SETQUOTA, USRQUOTA);

  int dir_fd = open(cf_box_root, O_DIRECTORY | O_PATH);
  if (dir_fd < 0)
    die("open: %m");

  if (syscall(SYS_quotactl_fd, dir_fd, quota_op, box_uid, dq_ptr) < 0)
    quotactl_error();

  close(dir_fd);
}

bool
set_quota(void)
{
  if (!block_quota && !inode_quota)
    return false;

  _raw_set_quota(block_quota, inode_quota);

  msg("Quota: Set block quota %d and inode quota %d\n", block_quota, inode_quota);
  return true;
}

void reset_quota(void)
{
  _raw_set_quota(0, 0);
  msg("Quota: Turned off\n");
}
