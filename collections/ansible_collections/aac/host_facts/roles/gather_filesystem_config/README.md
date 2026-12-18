# Ansible Role: gather_filesystem_config

**Authors:** Tim Coulter & Claude
**Date:** October 15, 2025
**Last reviewed:** 2026-12-15

> **Not re-verified (2026-12-15):** the run time under "Performance Considerations" and the values in "Example Output" come from a live host and were not repeated (the layout of the output and the module count were matched to the role); "Remediation Examples" describes LVM, fstab and modprobe on a RHEL 9 host, not this role. Everything else was checked against the role on that date.

Gathers comprehensive filesystem configuration for CIS RHEL 9 compliance validation. Part of the `aac.host_facts` collection.

## Description

This role performs extensive filesystem security analysis including:
- Disabled uncommon filesystem kernel modules (cramfs, freevxfs, jffs2, hfs, hfsplus, udf)
- Separate partition verification (/tmp, /var, /var/tmp, /var/log, /var/log/audit, /home)
- Mount option validation (nodev, nosuid, noexec)
- Sticky bit verification on world-writable directories
- USB storage module status
- Removable media detection
- Disk usage analysis
- /etc/fstab parsing

## Requirements

- RHEL 9 or compatible system
- ansible-core 2.15 or higher (`meta/main.yml`)
- Fact gathering enabled in the play (the role reads `ansible_date_time`)
- Root or sudo privileges

## Role Variables

Available variables with defaults (see `defaults/main.yml`):

```yaml
# Required separate partitions per CIS
required_separate_partitions:
  - /tmp
  - /var
  - /var/tmp
  - /var/log
  - /var/log/audit
  - /home

# Required mount options per partition
required_mount_options:
  /tmp: [nodev, nosuid, noexec]
  /dev/shm: [nodev, nosuid, noexec]
  /home: [nodev, nosuid]
  /var: [nodev, nosuid]
  /var/tmp: [nodev, nosuid, noexec]
  /var/log: [nodev, nosuid, noexec]
  /var/log/audit: [nodev, nosuid, noexec]

# Filesystem kernel modules that should be disabled
disabled_filesystems:
  - cramfs
  - freevxfs
  - jffs2
  - hfs
  - hfsplus
  - udf
  - vfat  # Optional, may be needed for EFI

# USB storage control: set true if USB storage should be disabled. With false,
# usb_storage.compliant is always true.
usb_storage_disabled: false

# World-writable directories that require the sticky bit
sticky_bit_required:
  - /tmp
  - /var/tmp
```

## Dependencies

None.

## Example Playbook

```yaml
---
- name: Gather filesystem configuration
  hosts: rhel9_servers
  become: yes
  roles:
    - aac.host_facts.gather_filesystem_config

- name: Display filesystem issues
  hosts: rhel9_servers
  tasks:
    - name: Show partitions without required mount options
      debug:
        var: item
      loop: "{{ host_filesystem_facts.separate_partitions.analysis }}"
      when: not item.compliant

    - name: Show filesystems not disabled
      debug:
        var: item
      loop: "{{ host_filesystem_facts.disabled_filesystem_modules.modules }}"
      when: not item.compliant

    - name: Show world-writable directories without sticky bit
      debug:
        var: host_filesystem_facts.sticky_bit.world_writable_without_sticky
      when: host_filesystem_facts.sticky_bit.world_writable_without_sticky | length > 0
```

## Facts Generated

This role sets the following fact variable: `host_filesystem_facts`

### Structure:

```yaml
host_filesystem_facts:
  disabled_filesystem_modules:
    modules:
      - module: cramfs
        loaded: false
        disabled: true                # modprobe -n -v shows an "install /bin/..." override
        compliant: true               # true only when disabled
      - module: freevxfs
        loaded: false
        disabled: true
        compliant: true
    all_compliant: true

  separate_partitions:
    required: [/tmp, /var, /var/tmp, /var/log, /var/log/audit, /home]
    analysis:
      - mount_point: /tmp
        is_separate_partition: true
        device: /dev/mapper/rhel-tmp
        fstype: xfs
        options: [rw, nodev, nosuid, noexec, relatime]
        required_options: [nodev, nosuid, noexec]
        missing_options: []
        has_all_required_options: true
        compliant: true
      - mount_point: /var
        is_separate_partition: false
        device: N/A
        fstype: N/A
        options: []
        compliant: false  # Not a separate partition
    all_present: false
    all_compliant: false

  mount_options:
    tmp:
      exists: true
      is_separate: true
      device: /dev/mapper/rhel-tmp
      fstype: xfs
      options: [rw, nodev, nosuid, noexec, relatime]
      has_nodev: true
      has_nosuid: true
      has_noexec: true
      fully_compliant: true
    dev_shm:
      exists: true
      device: tmpfs
      fstype: tmpfs
      options: [rw, nodev, nosuid, noexec]
      has_nodev: true
      has_nosuid: true
      has_noexec: true
      fully_compliant: true

  sticky_bit:
    required_directories: [/tmp, /var/tmp]
    analysis:
      - directory: /tmp
        exists: true
        mode: "1777"
        has_sticky_bit: true
        world_writable: true
        compliant: true
    world_writable_without_sticky: []  # List of paths
    all_compliant: true

  usb_storage:
    status: disabled                  # loaded | disabled | not_disabled
    loaded: false
    disabled: true
    compliant: true

  fstab:
    entries:
      - device: /dev/mapper/rhel-root
        mount_point: /
        fstype: xfs
        options: [defaults]
        dump: "0"
        pass: "0"
    entry_count: 5

  removable_media:
    mounted: []
    count: 0

  disk_usage:
    - mount_point: /
      size: 50G
      used: 10G
      available: 40G
      percent_used: "20%"

  all_mounted_filesystems:
    count: 12
    filesystems: [...]

  compliance_checks:
    all_fs_modules_disabled: true
    all_required_partitions_present: false
    all_mount_options_correct: false
    tmp_partition_secure: true
    dev_shm_secure: true
    sticky_bit_compliant: true
    usb_storage_compliant: true

  collection_timestamp: "2025-10-15T12:34:56Z"
```

## CIS Controls Covered

This role gathers facts for the following CIS RHEL 9 Benchmark controls. The numbers follow the edition of the benchmark the role was written against. The Rego library pinned in this repository implements CIS RHEL 9 v3.0.0, where the filesystem is also section 1.1 (`policies/benchmarks/cis/rhel_9/filesystem_validation.rego`).

**Section 1.1.1.x - Disable Uncommon Filesystems (9 controls):**
- **1.1.1.1**: whether the cramfs kernel module is loaded, disabled through a modprobe install override, or neither (lsmod and modprobe -n -v)
- **1.1.1.2**: whether the freevxfs kernel module is loaded, disabled through a modprobe install override, or neither (lsmod and modprobe -n -v)
- **1.1.1.3**: whether the jffs2 kernel module is loaded, disabled through a modprobe install override, or neither (lsmod and modprobe -n -v)
- **1.1.1.4**: whether the hfs kernel module is loaded, disabled through a modprobe install override, or neither (lsmod and modprobe -n -v)
- **1.1.1.5**: whether the hfsplus kernel module is loaded, disabled through a modprobe install override, or neither (lsmod and modprobe -n -v)
- **1.1.1.6**: whether the udf kernel module is loaded, disabled through a modprobe install override, or neither (lsmod and modprobe -n -v)
- **1.1.1.7**: whether the vfat kernel module is loaded, disabled through a modprobe install override, or neither (lsmod and modprobe -n -v)
- **1.1.1.8**: whether the usb_storage module is loaded, disabled through a modprobe install override, or neither, against the usb_storage_disabled variable
- **1.1.1.9**: module state for any further entries in the disabled_filesystems list, reported the same way as the named modules

**Section 1.1.2.1.x - /tmp Partition (4 controls):**
- **1.1.2.1.1**: whether /tmp is its own mount point, with device and filesystem type from findmnt
- **1.1.2.1.2**: whether the nodev option is present in the findmnt mount options of /tmp
- **1.1.2.1.3**: whether the noexec option is present in the findmnt mount options of /tmp
- **1.1.2.1.4**: whether the nosuid option is present in the findmnt mount options of /tmp

**Section 1.1.2.2.x - /dev/shm Partition (4 controls):**
- **1.1.2.2.1**: whether /dev/shm is its own mount point, with device and filesystem type from findmnt
- **1.1.2.2.2**: whether the nodev option is present in the findmnt mount options of /dev/shm
- **1.1.2.2.3**: whether the noexec option is present in the findmnt mount options of /dev/shm
- **1.1.2.2.4**: whether the nosuid option is present in the findmnt mount options of /dev/shm

**Section 1.1.2.3.x - /home Partition (3 controls):**
- **1.1.2.3.1**: whether /home is its own mount point, with device and filesystem type from findmnt
- **1.1.2.3.2**: whether the nodev option is present in the findmnt mount options of /home
- **1.1.2.3.3**: whether the nosuid option is present in the findmnt mount options of /home

**Section 1.1.2.4.x - /var Partition (3 controls):**
- **1.1.2.4.1**: whether /var is its own mount point, with device and filesystem type from findmnt
- **1.1.2.4.2**: whether the nodev option is present in the findmnt mount options of /var
- **1.1.2.4.3**: whether the nosuid option is present in the findmnt mount options of /var

**Section 1.1.2.5.x - /var/tmp Partition (4 controls):**
- **1.1.2.5.1**: whether /var/tmp is its own mount point, with device and filesystem type from findmnt
- **1.1.2.5.2**: whether the nodev option is present in the findmnt mount options of /var/tmp
- **1.1.2.5.3**: whether the noexec option is present in the findmnt mount options of /var/tmp
- **1.1.2.5.4**: whether the nosuid option is present in the findmnt mount options of /var/tmp

**Section 1.1.2.6.x - /var/log Partition (4 controls):**
- **1.1.2.6.1**: whether /var/log is its own mount point, with device and filesystem type from findmnt
- **1.1.2.6.2**: whether the nodev option is present in the findmnt mount options of /var/log
- **1.1.2.6.3**: whether the noexec option is present in the findmnt mount options of /var/log
- **1.1.2.6.4**: whether the nosuid option is present in the findmnt mount options of /var/log

**Section 1.1.2.7.x - /var/log/audit Partition (4 controls):**
- **1.1.2.7.1**: whether /var/log/audit is its own mount point, with device and filesystem type from findmnt
- **1.1.2.7.2**: whether the nodev option is present in the findmnt mount options of /var/log/audit
- **1.1.2.7.3**: whether the noexec option is present in the findmnt mount options of /var/log/audit
- **1.1.2.7.4**: whether the nosuid option is present in the findmnt mount options of /var/log/audit

**Section 1.1.x - Additional Controls:**
- **1.1.22**: world-writable directories on local filesystems that lack the sticky bit (find -xdev -type d), and the mode of each directory in sticky_bit_required

**Total: 36 controls** (9 + 4 + 4 + 3 + 3 + 4 + 4 + 4 + 1)

## Usage with OPA

The facts collected by this role can be posted to OPA for policy evaluation. Set `opa_url` to your OPA service and `filesystem_policy_path` to a policy written for this dictionary; do not hard-code the address:

```yaml
- name: Evaluate filesystem facts with OPA
  ansible.builtin.uri:
    url: "{{ opa_url }}/v1/data/{{ filesystem_policy_path }}"
    method: POST
    body_format: json
    body:
      input: "{{ host_filesystem_facts }}"
    return_content: true
  register: opa_filesystem_result
```

The matching CIS RHEL 9 module in the pinned Rego library (package `cis_rhel9.filesystem`, `policies/benchmarks/cis/rhel_9/filesystem_validation.rego`) reads a different input document (`input.mount_options`, `input.disabled_filesystem_modules`, `input.usb_storage`, `input.services`, `input.packages`), so it does not evaluate this dictionary as posted above; map the facts into that document first, or evaluate them with a policy of your own.

## Security Checks Performed

### 1. Disabled Filesystem Kernel Modules

Verifies that uncommon filesystem types are disabled to reduce attack surface:
- **cramfs**: Compressed ROM filesystem (rarely needed)
- **freevxfs**: Veritas filesystem (rarely needed on Linux)
- **jffs2**: Journalling Flash File System (embedded systems)
- **hfs/hfsplus**: Apple filesystems (rarely needed)
- **udf**: Universal Disk Format (optical media)
- **vfat**: FAT filesystem (may be needed for EFI boot)

**Check Method:**
- `lsmod | grep <module>` - Check if loaded
- `modprobe -n -v <module>` - Check if disabled in modprobe config

### 2. Separate Partitions

Validates that critical directories are on separate partitions:
- **/tmp**: Prevents /tmp filling up root filesystem
- **/var**: Prevents logs from filling root
- **/var/tmp**: Additional temp space isolation
- **/var/log**: Log isolation
- **/var/log/audit**: Audit log protection
- **/home**: User data isolation

**Why Important:** Prevents denial of service from one filesystem filling another.

### 3. Mount Options

Validates secure mount options on partitions:

**nodev**: No device files
- Prevents creation of device files that could be exploited

**nosuid**: No SUID/SGID
- Prevents privilege escalation via SUID programs on this filesystem

**noexec**: No execution
- Prevents running programs from this filesystem
- Critical for /tmp, /var/tmp where attackers often stage exploits

### 4. Sticky Bit on World-Writable Directories

Ensures directories like /tmp have sticky bit set:
- With sticky bit (1777): Only file owner can delete their files
- Without sticky bit (0777): Anyone can delete any file (security risk)

### 5. USB Storage

Validates USB storage module status:
- May need to be disabled in high-security environments
- Prevents data exfiltration via USB drives
- Prevents malware introduction via USB

## Common Issues Detected

**Critical Issues:**
- Required partitions not separate (e.g., /var/log not on separate partition)
- Missing noexec on /tmp or /var/tmp
- World-writable directories without sticky bit
- Uncommon filesystem modules loaded

**Warnings:**
- USB storage enabled (may be intentional)
- Removable media mounted
- Disk usage >80% (operational concern)

## Remediation Examples

### Create Separate /tmp Partition

```bash
# Create LVM logical volume
lvcreate -L 2G -n tmp rhel

# Format filesystem
mkfs.xfs /dev/rhel/tmp

# Add to /etc/fstab
echo "/dev/rhel/tmp  /tmp  xfs  defaults,nodev,nosuid,noexec  0 0" >> /etc/fstab

# Mount
systemctl daemon-reload
mount /tmp
```

### Fix Mount Options

```bash
# Edit /etc/fstab and add options
# Before: /dev/mapper/rhel-tmp  /tmp  xfs  defaults  0 0
# After:  /dev/mapper/rhel-tmp  /tmp  xfs  defaults,nodev,nosuid,noexec  0 0

# Remount
mount -o remount /tmp
```

### Disable Filesystem Module

```bash
# Create modprobe config
echo "install cramfs /bin/false" >> /etc/modprobe.d/cramfs.conf
echo "blacklist cramfs" >> /etc/modprobe.d/cramfs.conf

# Unload if currently loaded
rmmod cramfs 2>/dev/null || true
```

### Fix Sticky Bit

```bash
# Add sticky bit to world-writable directory
chmod +t /path/to/directory

# Verify
ls -ld /path/to/directory
# Should show: drwxrwxrwt
```

## Performance Considerations

This role makes several system calls:
- lsmod checks (with the defaults: 7 filesystem modules and usb_storage)
- findmnt for all mounted filesystems
- df for disk usage
- lsblk for removable media
- find for world-writable directories (limited to 20 results)

**Typical runtime**: 3-5 seconds per host

## Example Output

```
TASK [Display filesystem configuration summary] ********************************
ok: [server1] => {
    "msg": [
        "==========================================",
        "Filesystem Configuration Facts",
        "==========================================",
        "Disabled FS Modules: 7/7",
        "Required Separate Partitions: 4/6",
        "Partitions with Correct Options: 4/6",
        "",
        "/tmp partition:",
        "  Separate: True",
        "  nodev: True",
        "  nosuid: True",
        "  noexec: True",
        "",
        "/dev/shm:",
        "  nodev: True",
        "  nosuid: True",
        "  noexec: True",
        "",
        "Sticky Bit Compliance: True",
        "USB Storage: disabled",
        "World-writable without sticky: 0 found",
        "",
        "Compliance Summary:",
        "  FS Modules: True",
        "  Partitions: False",
        "  Mount Options: False",
        "  Sticky Bit: True",
        "=========================================="
    ]
}
```

## Integration with Other Roles

This role complements:
- `gather_grub_security` - Boot configuration
- `gather_auditd_facts` - Audit logs on /var/log/audit
- `gather_logging_config` - Logs on /var/log

## License

Apache-2.0
## Author Information

Created by Tim Coulter & Claude for CIS RHEL 9 compliance automation.
