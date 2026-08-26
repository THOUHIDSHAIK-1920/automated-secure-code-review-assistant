import java.sql.*;

public class Main {
    public static void main(String[] args) throws Exception {
        String userInput = "admin'; DROP TABLE users; --";
        Runtime.getRuntime().exec(userInput); // vulnerable
        
        Connection db = DriverManager.getConnection("jdbc:mysq://localhost");
        Statement statement = db.createStatement();
        statement.execute("SELECT * FROM users WHERE name = " + userInput); // vulnerable
    }
}
