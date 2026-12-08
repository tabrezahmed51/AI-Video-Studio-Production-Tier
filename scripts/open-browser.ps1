$port = 7860
for ($i = 0; $i -lt 120; $i++) {
    try {
        $client = New-Object System.Net.Sockets.TcpClient
        $client.Connect('127.0.0.1', $port)
        $client.Close()
        Start-Process "http://127.0.0.1:$port"
        exit 0
    } catch {
        Start-Sleep -Milliseconds 500
    }
}
