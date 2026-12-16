package dev.alperen.noncelab;

public record Transaction(String message, String publicKey_x, String z, String k, String r, String sig, String s) {

}