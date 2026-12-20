package simulator

import (
	"fmt"
	"math"
	"time"
)

// distanceKM измеряет дугу между заданными GPS-точками, а не длину реальной дороги.
func distanceKM(from, to Point) float64 {
	const radians = math.Pi / 180
	const earthRadiusKM = 6371.0

	dLat := (to.Latitude - from.Latitude) * radians
	dLon := (to.Longitude - from.Longitude) * radians
	a := math.Pow(math.Sin(dLat/2), 2) +
		math.Cos(from.Latitude*radians)*math.Cos(to.Latitude*radians)*math.Pow(math.Sin(dLon/2), 2)

	return 2 * earthRadiusKM * math.Asin(math.Sqrt(min(1, a)))
}

// legDuration задаёт время переезда: координата не может переместиться быстрее заданной скорости.
func legDuration(cfg Config, from, to Point) (time.Duration, error) {
	distance := distanceKM(from, to)
	if distance == 0 {
		return cfg.Interval, nil
	}

	speed := cfg.DefaultSpeed
	if to.SpeedKMH != nil && *to.SpeedKMH > 0 {
		speed = *to.SpeedKMH
	} else if from.SpeedKMH != nil && *from.SpeedKMH > 0 {
		speed = *from.SpeedKMH
	}

	duration := distance / speed * float64(time.Hour)
	if speed <= 0 || math.IsNaN(duration) || math.IsInf(duration, 0) || duration >= float64(math.MaxInt64) {
		return 0, fmt.Errorf("moving route leg requires a finite positive speed and duration")
	}

	return max(cfg.Interval, time.Duration(math.Ceil(duration))), nil
}
