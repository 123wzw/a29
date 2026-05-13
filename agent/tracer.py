#!/usr/bin/env python3
import sys
import os

if os.geteuid() != 0:
    print("Error: This program requires root privileges to run eBPF.")
    print("Please run with: sudo python3 tracer.py")
    sys.exit(1)

try:
    from bcc import BPF
except ImportError:
    print("Error: BCC library not found.")
    print("Please install BCC: https://github.com/iovisor/bcc/blob/master/INSTALL.md")
    sys.exit(1)

try:
    import redis
except ImportError:
    print("Error: redis library not found.")
    print("Please install: pip install redis")
    sys.exit(1)

import json
import time
from datetime import datetime

bpf_text = """
#include <uapi/linux/ptrace.h>
#include <linux/sched.h>

struct data_t {
    u32 pid;
    char comm[TASK_COMM_LEN];
    char filename[256];
    u64 timestamp;
    u32 syscall_type;
};

BPF_PERF_OUTPUT(events);

int trace_openat(struct pt_regs *ctx, int dfd, const char __user *filename, int flags, int mode) {
    struct data_t data = {};
    data.pid = bpf_get_current_pid_tgid() >> 32;
    bpf_get_current_comm(&data.comm, sizeof(data.comm));
    bpf_probe_read_user_str(&data.filename, sizeof(data.filename), filename);
    data.timestamp = bpf_ktime_get_ns();
    data.syscall_type = 0;
    events.perf_submit(ctx, &data, sizeof(data));
    return 0;
}

int trace_execve(struct pt_regs *ctx, const char __user *filename, const char __user *const __user *argv, const char __user *const __user *envp) {
    struct data_t data = {};
    data.pid = bpf_get_current_pid_tgid() >> 32;
    bpf_get_current_comm(&data.comm, sizeof(data.comm));
    bpf_probe_read_user_str(&data.filename, sizeof(data.filename), filename);
    data.timestamp = bpf_ktime_get_ns();
    data.syscall_type = 1;
    events.perf_submit(ctx, &data, sizeof(data));
    return 0;
}
"""

b = BPF(text=bpf_text)
b.attach_kprobe(event="__x64_sys_openat", fn_name="trace_openat")
b.attach_kprobe(event="__x64_sys_execve", fn_name="trace_execve")

print("Connecting to Redis...")
r = redis.Redis(host='localhost', port=6379, db=0, socket_connect_timeout=5)
try:
    r.ping()
    print("Redis connected successfully!")
except redis.ConnectionError:
    print("Error: Could not connect to Redis at localhost:6379")
    print("Please ensure Redis is running and accessible.")
    sys.exit(1)

stream_name = "audit_events"

def check_alert(filename, pid, comm, syscall_type):
    import pwd
    
    try:
        uid = int(os.popen(f"ps -o uid= -p {pid}").read().strip())
        user_info = pwd.getpwuid(uid)
        username = user_info.pw_name
        is_root = uid == 0
    except:
        username = "unknown"
        is_root = False
    
    is_alert = False
    alert_type = None
    alert_reason = None
    
    if syscall_type == 0:
        if "/etc/shadow" in filename:
            is_alert = True
            alert_type = "shadow_access"
            alert_reason = f"Access to /etc/shadow detected"
    elif syscall_type == 1:
        if "chmod" in comm and "777" in filename:
            is_alert = True
            alert_type = "chmod_777"
            alert_reason = "chmod 777 execution detected"
    
    if is_alert and not is_root:
        return {
            "alert": True,
            "alert_type": alert_type,
            "alert_reason": alert_reason,
            "username": username,
            "is_root": is_root
        }
    return None

def print_event(cpu, data, size):
    event = b["events"].event(data)
    timestamp = datetime.fromtimestamp(time.time()).isoformat()
    filename = event.filename.decode('utf-8', 'replace')
    comm = event.comm.decode('utf-8', 'replace')
    syscall_type = 0 if event.syscall_type == 0 else 1
    
    alert_info = check_alert(filename, event.pid, comm, syscall_type)
    
    data = {
        "pid": event.pid,
        "comm": comm,
        "filename": filename,
        "timestamp": timestamp,
        "syscall_type": "openat" if syscall_type == 0 else "execve",
        "is_alert": alert_info is not None
    }
    
    if alert_info:
        data.update(alert_info)
    
    r.xadd(stream_name, {"data": json.dumps(data)})
    
    prefix = "[ALERT] " if alert_info else "[INFO] "
    alert_msg = f" - {alert_info['alert_reason']} (user: {alert_info['username']})" if alert_info else ""
    print(f"{prefix}[{timestamp}] PID: {event.pid}, Comm: {comm}, File: {filename}{alert_msg}")

b["events"].open_perf_buffer(print_event)

print("Tracing syscalls... Press Ctrl-C to end.")
while True:
    try:
        b.perf_buffer_poll()
    except KeyboardInterrupt:
        print("\nDetaching...")
        exit()
