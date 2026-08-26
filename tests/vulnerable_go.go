package main
import (
    "database/sql"
    "fmt"
)
func main() {
    db.Query(fmt.Sprintf("SELECT * FROM users WHERE user = %s", userInput))
}
