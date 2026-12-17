import sys
sys.path.append('/usr/share/sumo/tools')
import traci

traci.init(8813)
step = 0
while step < 2000:
    traci.simulationStep()
    vehicles = traci.vehicle.getIDList()
    # Show all vehicles, highlight Train_2 specifically
    for v in vehicles:
        pos = traci.vehicle.getPosition(v)
        speed = traci.vehicle.getSpeed(v)
        route = traci.vehicle.getRouteID(v)
        edge = traci.vehicle.getRoadID(v)
        # Print all steps for Train_2, only junction steps for others
        if v == 'Train_2' or edge == 'track_X_C':
            print(f'Step {step:4d}: {v} route={route} '
                  f'edge={edge} pos=({pos[0]:.1f},{pos[1]:.1f}) '
                  f'speed={speed:.2f}m/s')
    step += 1
traci.close()
print('Done')
