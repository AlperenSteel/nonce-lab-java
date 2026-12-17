package dev.alperen.noncelab;

import com.google.gson.Gson;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.InputStream;
import java.net.BindException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Map;

/**
 * Serves the presentation page on this computer only. Each time the page asks for a run, the chosen
 * victim signs its two messages and the attacker's math is applied to the files it wrote.
 *
 * <p>The port is 8080 unless another one is given as the first argument.
 */
public class DemoServer {

    private static final int DEFAULT_PORT = 8080;

    private static final Gson GSON = new Gson();

    /** The only files the server will hand out, with their content types. */
    private static final Map<String, String> PAGE_FILES = Map.of(
            "/index.html", "text/html; charset=utf-8",
            "/style.css", "text/css; charset=utf-8",
            "/app.js", "text/javascript; charset=utf-8",
            "/fonts/archivo-latin.woff2", "font/woff2",
            "/fonts/archivo-latin-ext.woff2", "font/woff2",
            "/fonts/martian-mono-latin.woff2", "font/woff2"
    );

    private record Run(Transaction first, Transaction second, AttackResult attack) {
    }

    private record Failure(String error) {
    }

    public static void main(String[] args) throws IOException {
        int port = args.length > 0 ? Integer.parseInt(args[0]) : DEFAULT_PORT;
        HttpServer server;
        try {
            server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), port), 0);
        } catch (BindException e) {
            System.err.println("Port " + port + " is already in use. Try another one: ./gradlew run --args=8081");
            System.exit(1);
            return;
        }
        server.createContext("/", DemoServer::servePageFile);
        server.createContext("/api/run", DemoServer::serveRun);
        server.start();
        System.out.println("Open http://localhost:" + port + " (press Ctrl+C here to stop)");
    }

    private static void servePageFile(HttpExchange exchange) throws IOException {
        String path = exchange.getRequestURI().getPath();
        if (path.equals("/")) {
            path = "/index.html";
        }
        String contentType = PAGE_FILES.get(path);
        if (contentType == null) {
            respond(exchange, 404, "text/plain; charset=utf-8", "Not found".getBytes(StandardCharsets.UTF_8));
            return;
        }
        try (InputStream file = DemoServer.class.getResourceAsStream("/web" + path)) {
            respond(exchange, 200, contentType, file.readAllBytes());
        }
    }

    private static void serveRun(HttpExchange exchange) throws IOException {
        if (!exchange.getRequestMethod().equals("POST")) {
            respondJson(exchange, 405, new Failure("Use POST"));
            return;
        }
        try {
            respondJson(exchange, 200, run(exchange.getRequestURI().getQuery()));
        } catch (IllegalArgumentException e) {
            respondJson(exchange, 400, new Failure(e.getMessage()));
        } catch (IOException | RuntimeException e) {
            e.printStackTrace();
            respondJson(exchange, 500, new Failure(e.toString()));
        }
    }

    private static Run run(String query) throws IOException {
        String[] noArguments = {};
        if ("victim=manual".equals(query)) {
            Victim.main(noArguments);
        } else if ("victim=library".equals(query)) {
            LibraryVictim.main(noArguments);
        } else {
            throw new IllegalArgumentException("Expected victim=manual or victim=library");
        }
        Transaction first = TransactionFiles.read(TransactionFiles.fileName(1));
        Transaction second = TransactionFiles.read(TransactionFiles.fileName(2));
        return new Run(first, second, AttackResult.from(first, second));
    }

    private static void respondJson(HttpExchange exchange, int status, Object body) throws IOException {
        respond(exchange, status, "application/json; charset=utf-8", GSON.toJson(body).getBytes(StandardCharsets.UTF_8));
    }

    private static void respond(HttpExchange exchange, int status, String contentType, byte[] body) throws IOException {
        try (exchange) {
            exchange.getResponseHeaders().set("Content-Type", contentType);
            exchange.getResponseHeaders().set("Cache-Control", "no-store");
            exchange.sendResponseHeaders(status, body.length);
            exchange.getResponseBody().write(body);
        }
    }
}
