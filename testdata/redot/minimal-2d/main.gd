extends Node2D

const SPEED := 200.0


func _process(delta: float) -> void:
	position += Input.get_vector("ui_left", "ui_right", "ui_up", "ui_down") * SPEED * delta
