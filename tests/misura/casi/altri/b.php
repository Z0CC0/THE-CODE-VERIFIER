<?php $n = $_GET['n']; system('ping ' . $n); echo $n; mysqli_query($c, "select * from t where n='$n'");
