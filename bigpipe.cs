using System;
using System.Net;
using System.Net.Sockets;

class bigPipe
{
    public static void Main(string[] args)
    {
        if (args.Length != 4)
        {
            Console.WriteLine("Usage: bigPipe <local_port> <remote_ip> <remote_port> <source_port>");
            return;
        }

        int localPort = int.Parse(args[0]);
        string remoteIp = args[1];
        int remotePort = int.Parse(args[2]);
        int sourcePort = int.Parse(args[3]);

        try
        {
            // Listen on the specified local port (binds to 0.0.0.0)
            TcpListener listener = new TcpListener(IPAddress.Any, localPort);
            listener.Start();
            Console.WriteLine($"Listening on 0.0.0.0:{localPort}");

            // Accept the first client connection
            using (TcpClient client = listener.AcceptTcpClient())
            {
                Console.WriteLine("Client connected!");

                // Bind the remote connection to the specified source port
                using (TcpClient remoteClient = new TcpClient(new IPEndPoint(IPAddress.Any, sourcePort)))
                {
                    // Connect to the remote server
                    remoteClient.Connect(remoteIp, remotePort);
                    Console.WriteLine($"Connected to {remoteIp}:{remotePort} from source port {sourcePort}");

                    // Get streams for data forwarding
                    using (NetworkStream clientStream = client.GetStream())
                    using (NetworkStream remoteStream = remoteClient.GetStream())
                    {
                        // Forward data between the client and remote server
                        ForwardData(clientStream, remoteStream);
                    }
                }
            }

            listener.Stop();
            Console.WriteLine("Connection closed, exiting.");
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Error: {ex.Message}");
        }
    }

    private static void ForwardData(NetworkStream clientStream, NetworkStream remoteStream)
    {
        // Buffer to hold data
        byte[] buffer = new byte[4096];
        int bytesRead;

        try
        {
            // Forward data from client to remote server
            while (clientStream.DataAvailable && (bytesRead = clientStream.Read(buffer, 0, buffer.Length)) > 0)
            {
                remoteStream.Write(buffer, 0, bytesRead);
            }

            // Forward data from remote server to client
            while (remoteStream.DataAvailable && (bytesRead = remoteStream.Read(buffer, 0, buffer.Length)) > 0)
            {
                clientStream.Write(buffer, 0, bytesRead);
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Error during data forwarding: {ex.Message}");
        }
    }
}
