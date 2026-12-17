package dev.alperen.noncelab;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Reads and writes the transactionN.json files that the victims create and the attacker reads.
 */
final class TransactionFiles {

    private static final Gson GSON = new GsonBuilder().setPrettyPrinting().create();

    private TransactionFiles() {
    }

    static String fileName(int transactionNumber) {
        return "transaction" + transactionNumber + ".json";
    }

    static void write(String fileName, Transaction transaction) throws IOException {
        String json = GSON.toJson(transaction) + "\n";
        Files.writeString(Path.of(fileName), json);
    }

    static Transaction read(String fileName) throws IOException {
        String json = Files.readString(Path.of(fileName));
        return GSON.fromJson(json, Transaction.class);
    }
}
