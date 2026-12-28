package com.example.vulnlab.controller;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import org.w3c.dom.Document;
import org.xml.sax.InputSource;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.IOException;
import java.io.StringReader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.HashMap;
import java.util.Map;
import java.util.regex.Pattern;

@RestController
@RequestMapping("/api")
public class MixedSecurityController {

    private static final int MAX_ALLOCATION_MB = 5;
    private static final int MAX_REGEX_INPUT_LENGTH = 100;
    private static final Pattern SAFE_ALPHA_PATTERN = Pattern.compile("^[a-zA-Z0-9_-]{1,100}$");

    // =========================================================================
    // ENDPOINTS VULNERABLES (INTENCIONADOS)
    // =========================================================================

    // 1. VULNERABLE: HTTP Response Splitting (CWE-113)
    // Uso de HttpServletResponse sin sanitizar saltos de línea (CRLF)
    @GetMapping("/redirect-lang")
    public void httpResponseSplitting(@RequestParam(defaultValue = "es") String lang,
                                      HttpServletResponse response) throws IOException {
        response.setHeader("Set-Cookie", "user_lang=" + lang);
        response.addHeader("X-Custom-Lang", lang);
        response.getWriter().write("Idioma configurado: " + lang);
    }

    // 2. VULNERABLE: Missing Authorization (CWE-862)
    // Endpoint administrativo accesible sin validar rol ni sesión del usuario
    @DeleteMapping("/admin/users/{userId}")
    public Map<String, Object> deleteUser(@PathVariable String userId, HttpServletRequest request) {
        Map<String, Object> result = new HashMap<>();
        result.put("status", "deleted");
        result.put("deletedUserId", userId);
        result.put("requestedByIp", request.getRemoteAddr());
        return result;
    }

    // 3. VULNERABLE: Unrestricted Upload of File with Dangerous Type (CWE-434)
    // Permite subir cualquier extensión (.jsp, .sh, .exe, .html) en un directorio estático público
    @PostMapping(value = "/upload", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public Map<String, String> uploadFile(@RequestParam("file") MultipartFile file) throws IOException {
        Path uploadDir = Paths.get("src/main/resources/static/uploads");
        Files.createDirectories(uploadDir);

        String originalFilename = file.getOriginalFilename();
        Path destination = uploadDir.resolve(originalFilename);
        Files.write(destination, file.getBytes());

        return Map.of(
                "message", "Archivo subido correctamente",
                "path", "/uploads/" + originalFilename
        );
    }

    // =========================================================================
    // ENDPOINTS CORREGIDOS / MITIGADOS
    // =========================================================================

    // 4. CORREGIDO: Protección contra XXE (CWE-611)
    // Se deshabilitan completamente los DOCTYPE y entidades externas en DocumentBuilderFactory
    @PostMapping(value = "/xml/parse", consumes = MediaType.APPLICATION_XML_VALUE)
    public ResponseEntity<String> parseXmlSafely(@RequestBody String xmlPayload) {
        try {
            DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
            dbf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
            dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
            dbf.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
            dbf.setXIncludeAware(false);
            dbf.setExpandEntityReferences(false);

            DocumentBuilder db = dbf.newDocumentBuilder();
            Document doc = db.parse(new InputSource(new StringReader(xmlPayload)));

            String rootContent = doc.getDocumentElement().getTextContent();
            return ResponseEntity.ok("Contenido procesado de forma segura: " + rootContent);
        } catch (Exception e) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                    .body("XML rechazado por política de seguridad: " + e.getMessage());
        }
    }

    // 5. CORREGIDO: Protección contra Uncontrolled Resource Consumption (CWE-400)
    // Se imponen cotas estrictas de memoria local, longitud de entrada y regex lineal sin backtracking
    @GetMapping("/resources/allocate")
    public ResponseEntity<String> allocateMemorySafely(@RequestParam(defaultValue = "1") int megabytes,
                                                       @RequestParam(required = false) String regexInput) {
        if (megabytes < 1 || megabytes > MAX_ALLOCATION_MB) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                    .body("Error: el parámetro 'megabytes' debe estar entre 1 y " + MAX_ALLOCATION_MB + " MB.");
        }

        // Reserva temporal acotada sin acumulación global en memoria estática/instancia
        byte[] boundedBuffer = new byte[megabytes * 1024 * 1024];
        int allocatedBytes = boundedBuffer.length;

        boolean matched = false;
        if (regexInput != null) {
            if (regexInput.length() > MAX_REGEX_INPUT_LENGTH) {
                return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                        .body("Error: 'regexInput' excede el máximo permitido de " + MAX_REGEX_INPUT_LENGTH + " caracteres.");
            }
            // Expresión regular lineal (sin cuantificadores anidados vulnerables a ReDoS)
            matched = SAFE_ALPHA_PATTERN.matcher(regexInput).matches();
        }

        return ResponseEntity.ok(
                "Asignación temporal controlada: " + (allocatedBytes / (1024 * 1024)) + " MB | Regex match: " + matched
        );
    }
}
