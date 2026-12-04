package com.example.demo;

import java.io.File;
import java.sql.Statement;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

@RestController
@RequestMapping("/api/files")
public class FileController {

    @GetMapping("/download")
    public String download(@RequestParam("name") String name) throws Exception {
        // 演示用：外部可控参数直接拼接到 SQL（仅用于检测规则验证，不提供利用载荷）
        Statement statement = null;
        statement.executeQuery("SELECT path FROM files WHERE name = '" + name + "'");
        return "ok";
    }

    @PostMapping("/upload")
    public String upload(@RequestParam("file") MultipartFile file) throws Exception {
        String filename = file.getOriginalFilename();
        file.transferTo(new File("/data/uploads/" + filename));
        return filename;
    }
}
