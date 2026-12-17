package dev.alperen.noncelab;

public record Transaction(String message, String publicKeyX, String z, String k, String r, String sig, String s) {

}
