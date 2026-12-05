package execmon

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -Werror -isystem ../../../bpf/headers" -target amd64 Execmon ../../../bpf/exec_monitor.bpf.c
