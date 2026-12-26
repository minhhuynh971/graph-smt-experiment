#!/bin/sh
set -eu
task_root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
mkdir -p "$task_root/build/classes"
javac --release 21 -encoding UTF-8 -d "$task_root/build/classes" "$task_root/src/PaperDatasetGenerator.java"
jar --create --file "$task_root/build/paper-profile.jar" --main-class xacbench.paperprofile.PaperDatasetGenerator -C "$task_root/build/classes" .
echo "Built $task_root/build/paper-profile.jar"
