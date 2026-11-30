package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"strings"
)

const LICENSE_SECRET = "AEGIS_PONGSAKORN_SECRET_2026_V1"

func main() {
	if len(os.Args) < 2 {
		log.Println("วิธีใช้: go run main.go [ชื่อลูกค้า/อีเมล]")
		log.Println("ตัวอย่าง: go run main.go Pongsakorn")
		os.Exit(1)
	}

	customerName := os.Args[1]

	safeName := strings.ToUpper(strings.TrimSpace(customerName))
	safeName = strings.Map(func(r rune) rune {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			return r
		}
		return -1
	}, safeName)
	if len(safeName) == 0 {
		safeName = "USER"
	}
	if len(safeName) > 12 {
		safeName = safeName[:12]
	}

	// 4 bytes random salt
	saltBytes := make([]byte, 4)
	rand.Read(saltBytes)
	salt := strings.ToUpper(hex.EncodeToString(saltBytes))

	payload := fmt.Sprintf("AEGIS-PRO-%s-%s", safeName, salt)
	hasher := sha256.New()
	hasher.Write([]byte(payload + ":" + LICENSE_SECRET))
	fullHash := strings.ToUpper(hex.EncodeToString(hasher.Sum(nil)))
	sig := fullHash[:12]

	licenseKey := fmt.Sprintf("%s-%s", payload, sig)

	fmt.Println("==================================================")
	fmt.Println("  AEGIS Shield - Pro License Key Generator")
	fmt.Println("==================================================")
	fmt.Printf("ลูกค้า (Customer):      %s\n", customerName)
	fmt.Printf("รหัสคีย์ (License Key):    %s\n", licenseKey)
	fmt.Println("==================================================")
	fmt.Println("วิธีส่งมอบให้ลูกค้า:")
	fmt.Println("1. ส่งรหัสคีย์ด้านบนให้ลูกค้าทางอีเมลหรือแชท")
	fmt.Println("2. ลูกค้านำรหัสคีย์ไปวางในช่อง 'เปิดใช้งาน License Key' บน Dashboard")
	fmt.Println("   หรือบันทึกไว้ในไฟล์ 'license.key' ในโฟลเดอร์โปรแกรม")
	fmt.Println("==================================================")
}
