# Ansible Role: gather_user_security

**Last reviewed:** 2026-12-15

> **Not re-verified (2026-12-15):** the run time quoted under "Performance Considerations" (30-60 seconds) is a measurement on a live host and was not repeated. Everything else was checked against the role on that date.

Gathers comprehensive user account security facts for CIS RHEL 9 compliance validation. Part of the `aac.host_facts` collection; the role only gathers, it holds no policy logic.

## Description

This role performs extensive user account security analysis including:
- Complete user and group enumeration from `/etc/passwd`, `/etc/shadow`, `/etc/group`
- User classification (interactive vs system accounts)
- Password aging policy validation
- Home directory existence, ownership, and permissions
- Insecure dotfile detection (.netrc, .forward, .rhosts)
- Shell timeout (TMOUT) configuration
- Default umask validation
- Root PATH integrity checks
- Duplicate UID/GID/username detection
- System account security validation
- Root account verification (UID 0, GID 0)
- Shadow file integrity checks

## Requirements

- RHEL 9 or compatible system
- ansible-core 2.15 or higher (`meta/main.yml`)
- Fact gathering enabled in the play (the role reads `ansible_date_time`)
- Root or sudo privileges (required to read /etc/shadow)

## Role Variables

Available variables with defaults (see `defaults/main.yml`):

```yaml
# System UID threshold (users below this are system accounts)
system_uid_min: 1000

# System GID threshold (defined, not read by the tasks)
system_gid_min: 1000

# Files to check in user home directories
user_dotfiles_to_check:
  - .netrc
  - .forward
  - .rhosts

# Shells that indicate a disabled account
disabled_shells:
  - /sbin/nologin
  - /usr/sbin/nologin
  - /bin/false
  - /usr/bin/false

# Shadow password fields that mean "no usable password"
disabled_password_indicators:
  - "!!"
  - "*"
  - "!"

# Maximum acceptable umask
max_acceptable_umask: "027"

# Maximum acceptable shell timeout (seconds)
max_acceptable_timeout: 900

# Expected home directory permissions
expected_home_dir_mode: "750"
```

`defaults/main.yml` also defines `shell_config_files`, `umask_config_files` and `root_path_files`. The tasks do not read them: TMOUT is searched in `/etc/profile`, `/etc/bashrc` and `/etc/profile.d/*.sh`, the umask in `/etc/profile`, `/etc/bashrc` and `/etc/login.defs`, and the root PATH comes from `su - root -c 'echo $PATH'`.

## Dependencies

None.

## Example Playbook

```yaml
---
- name: Gather user security facts
  hosts: rhel9_servers
  become: yes
  roles:
    - aac.host_facts.gather_user_security

- name: Display user security issues
  hosts: rhel9_servers
  tasks:
    - name: Show duplicate UIDs
      debug:
        var: host_user_security_facts.duplicates.uids
      when: host_user_security_facts.duplicates.has_duplicate_uids

    - name: Show insecure dotfiles
      debug:
        var: host_user_security_facts.dotfiles.violations
      when: host_user_security_facts.dotfiles.has_violations

    - name: Show system account violations
      debug:
        var: host_user_security_facts.system_account_security.violations
      when: host_user_security_facts.system_account_security.has_violations
```

## Facts Generated

This role sets the following fact variable: `host_user_security_facts`

### Structure:

```yaml
host_user_security_facts:
  users:
    all_users: [...]           # All users from /etc/passwd
    interactive_users: [...]   # UID >= 1000, valid shell
    system_accounts: [...]     # UID < 1000, UID != 0
    total_users: 42
    interactive_count: 5
    system_count: 36

  groups:
    all_groups: [...]
    total_groups: 45

  password_aging:
    users_with_aging:
      - name: "user1"
        uid: 1000
        aging_info:
          "Last password change": "Oct 15, 2025"
          "Password expires": "Jan 13, 2026"
          "Password inactive": "never"
          # ... other aging fields

  home_directories:
    info:
      - user: "user1"
        path: "/home/user1"
        exists: true
        owner: "user1"
        group: "user1"
        mode: "0750"
        permissions_octal: "750"
        owned_by_user: true
      # a home that does not exist carries only user, path and exists: false
    missing: [...]              # Homes that don't exist
    wrong_owner: [...]          # Homes not owned by user
    insecure_permissions: [...]  # Homes with mode > 750

  dotfiles:
    violations:
      - user: "user1"
        file: ".netrc"
        path: "/home/user1/.netrc"
    has_violations: true

  shell_security:
    timeout: 900                # TMOUT value in seconds, 0 when not set
    timeout_configured: true
    timeout_acceptable: true    # <= max_acceptable_timeout

  umask:
    value: "027"                # "022" when no umask line is found
    acceptable: true            # >= max_acceptable_umask

  root_account:
    uid_zero_accounts:
      - name: "root"
        uid: 0
        gid: 0
    multiple_uid_zero: false
    root_gid: 0
    root_gid_correct: true
    path: "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin"
    path_directories: [...]
    path_analysis:
      - path: "/usr/local/bin"
        owner: "root"
        permissions: "755"
        world_writable: false
        exists: true
    path_has_dot: false
    path_has_empty: false
    path_world_writable: []

  duplicates:
    uids:
      - uid: 1001
        users: ["user1", "user2"]
    gids: [...]                 # - gid: 1001, groups: ["g1", "g2"]
    usernames: [...]            # - username: "user1", uids: [1001, 1002]
    has_duplicate_uids: false
    has_duplicate_gids: false
    has_duplicate_usernames: false

  system_account_security:
    violations:
      - user: "daemon"
        uid: 2
        shell: "/bin/bash"
        violations: ["shell_not_disabled"]   # and/or "password_set"
    has_violations: false

  shadow_integrity:
    shadow_readable: true
    users_in_passwd: 42
    users_in_shadow: 42
    shadow_passwd_sync: true

  collection_timestamp: "2025-10-15T12:34:56Z"
```

## CIS Controls Covered

This role gathers facts for the following CIS RHEL 9 Benchmark controls. The numbers follow the earlier edition of the benchmark the role was written against (sections 5.5 and 6.2). The Rego library pinned in this repository implements CIS RHEL 9 v3.0.0, where user accounts and environment are section 5.4 (`policies/benchmarks/cis/rhel_9/pam_validation.rego`) and local user and group settings are section 7.2 (`user_group_validation.rego`).

**Section 5.5.x - User Account Security:**
- **5.5.1.1**: the minimum-days-between-changes value from chage -l for each account in /etc/passwd
- **5.5.1.2**: the maximum password age from chage -l for each account
- **5.5.1.3**: the warning-days value from chage -l for each account
- **5.5.1.4**: the inactivity-lock value from chage -l for each account
- **5.5.1.5**: the last-password-change date from chage -l for each account (the comparison with the current date is left to the policy)
- **5.5.2**: system accounts (UID below the system UID minimum, excluding root) whose shell is not a disabled shell or whose shadow entry holds a usable password
- **5.5.3**: the GID of the root account in /etc/passwd
- **5.5.4**: the last umask value found in /etc/profile, /etc/bashrc and /etc/login.defs, compared with the configured maximum
- **5.5.5**: the last TMOUT value found in /etc/profile, /etc/bashrc and /etc/profile.d/*.sh, compared with the configured maximum

**Section 6.2.x - System Maintenance:**
- **6.2.1**: the shadow_integrity facts: counts of accounts in /etc/passwd and /etc/shadow and whether the two match
- **6.2.2**: the password field of each parsed /etc/shadow entry
- **6.2.3**: the GID of each /etc/passwd account alongside the full list of groups parsed from /etc/group
- **6.2.5**: UIDs that appear more than once in /etc/passwd
- **6.2.6**: GIDs that appear more than once in /etc/group
- **6.2.7**: user names that appear more than once in /etc/passwd
- **6.2.8**: the full group list parsed from /etc/group (the role does not itself flag repeated group names)
- **6.2.9**: the root PATH split into directories, flagging empty entries, a current-directory entry, and directories that are world-writable
- **6.2.10**: every account with UID 0 in /etc/passwd
- **6.2.11**: whether each interactive user's home directory exists
- **6.2.12**: whether each existing interactive-user home directory is owned by that user
- **6.2.13**: the octal mode of each existing interactive-user home directory, compared with the configured expected mode
- **6.2.14**: whether a .netrc file exists in each interactive user's home directory
- **6.2.15**: whether a .forward file exists in each interactive user's home directory
- **6.2.16**: whether a .rhosts file exists in each interactive user's home directory

**Total: 24 controls** (9 in section 5.5, 15 in section 6.2)

## Usage with OPA

The facts collected by this role can be posted to OPA for policy evaluation. Set `opa_url` to your OPA service and `user_security_policy_path` to a policy written for this dictionary; do not hard-code the address:

```yaml
- name: Evaluate user security facts with OPA
  ansible.builtin.uri:
    url: "{{ opa_url }}/v1/data/{{ user_security_policy_path }}"
    method: POST
    body_format: json
    body:
      input: "{{ host_user_security_facts }}"
    return_content: true
  register: opa_user_result
```

The matching CIS RHEL 9 module in the pinned Rego library (package `cis_rhel9.user_group`, `policies/benchmarks/cis/rhel_9/user_group_validation.rego`) reads a different input document (`input.user_group`, `input.services`, `input.packages`), so it does not evaluate this dictionary as posted above; map the facts into that document first, or evaluate them with a policy of your own.

## Security Checks Performed

### 1. User Account Validation
- Enumerates all users from `/etc/passwd`
- Classifies users as interactive (UID >= 1000) or system (UID < 1000)
- Validates user shells
- Checks password field in passwd (should be 'x' for shadow passwords)

### 2. Password Aging
- Uses `chage -l` to get detailed password aging for each user
- Records the last password change date
- Records the password expiration settings
- Records the inactivity and account-expiry fields, from which a policy identifies inactive or expired accounts

### 3. Home Directory Security
- Verifies home directory existence
- Checks ownership (should be owned by user)
- Validates permissions (should be 750 or more restrictive)
- Identifies missing home directories

### 4. Insecure Dotfiles
- Scans for `.netrc` (FTP credentials)
- Scans for `.forward` (email forwarding)
- Scans for `.rhosts` (remote login)
- Reports all instances found

### 5. System Account Security
- Identifies system accounts (UID < 1000, UID != 0)
- Checks that shells are disabled (`disabled_shells`: /sbin/nologin, /usr/sbin/nologin, /bin/false, /usr/bin/false)
- Checks that passwords are locked (`disabled_password_indicators`: !!, *, !)
- Reports violations

### 6. Root Account Integrity
- Finds all UID 0 accounts (should only be 'root')
- Validates root GID is 0
- Analyzes root PATH for:
  - Current directory (.)
  - Empty entries (::)
  - World-writable directories
  - Owner of each directory (recorded in `path_analysis`; not flagged by the role)

### 7. Duplicate Detection
- Scans for duplicate UIDs across different usernames
- Scans for duplicate GIDs across different group names
- Scans for duplicate usernames with different UIDs

### 8. Shell Security
- Extracts TMOUT value from shell configuration files
- Reports whether a timeout is configured and <= `max_acceptable_timeout` (900 seconds by default)

### 9. Default Umask
- Extracts umask from system configuration
- Reports whether the umask is `max_acceptable_umask` (027 by default) or more restrictive (a numeric comparison of the two values)

## Common Issues Detected

**Critical Issues:**
- Multiple UID 0 accounts (should only be root)
- Insecure dotfiles in user homes (.netrc, .forward, .rhosts)
- System accounts with login shells
- World-writable directories in root PATH

**Warnings:**
- Missing home directories for interactive users
- Home directories not owned by user
- Insecure home directory permissions (> 750)
- No shell timeout configured
- Weak default umask (< 027)
- Duplicate UIDs, GIDs, or usernames

## Performance Considerations

This role performs extensive checks and may take 30-60 seconds on systems with many users. Key operations:

- Reads `/etc/passwd`, `/etc/shadow`, `/etc/group`
- Runs `chage -l` for each user (can be slow with many users)
- Stats each interactive user's home directory
- Checks for dotfiles in each home directory
- Analyzes root PATH directories

For systems with 100+ users, consider running this role less frequently or during maintenance windows.

## License

Apache-2.0
## Author Information

Created for CIS RHEL 9 compliance automation.
