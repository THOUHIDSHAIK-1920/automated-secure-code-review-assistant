function render(userInput) {
    document.getElementById("output").innerHTML = userInput; // vulnerable
    eval(userInput); // vulnerable
}
