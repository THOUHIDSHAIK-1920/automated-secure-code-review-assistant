<?php
$user_input = $_GET['input'];
eval($user_input); // vulnerable
system($user_input); // vulnerable
include($user_input); // vulnerable
?>
